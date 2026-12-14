package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 使用实际编号分配、配置提交和读回，队列与打标命令均在临时目录模拟。
// 让首次双向设置跨过旧的单步超时，并验证关闭最后一条策略能释放新编号。
func TestSQM620ColdScriptRoundTrip(t *testing.T) {
	dir := delayHTTPEnv(t)
	writeFileT(t, filepath.Join(dir, "run", "native_dp.disabled"), "1")
	writeFileT(t, filepath.Join(dir, "data", "rules.json"), `{"version":1,"devices":{"`+delayTestMAC+`":{"ip":"192.168.43.5"}},"blacklist":[],"whitelist":[]}`)
	for _, name := range []string{"apply_device_rule.sh", "tc_restore_plan.sh", "hnc_json", "json_set.sh", "json_set_batch.sh"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "bin", name))
		if err != nil {
			t.Fatal(err)
		}
		writeStub(t, dir, name, string(b))
	}
	writeStub(t, dir, "iptables_manager.sh", `echo "$1 $3 $4" >> "$HNC_DIR/run/calls.log"
case "$1" in mark|unmark) exit 0;; *) exit 1;; esac`)
	writeStub(t, dir, "tc_manager.sh", `echo "tc $1 $3 $4" >> "$HNC_DIR/run/calls.log"
case "$1:$4" in
    set_sqm:on) sleep 22 || exit 77
        echo SQM_APPLY_MODE=on; echo SQM_QDISC=fq_codel; echo SQM_QDISC_UP=fq_codel ;;
    set_sqm:off) echo SQM_APPLY_MODE=off ;;
    remove:*) echo LIMIT_VERIFY=verified ;;
    *) exit 77 ;;
esac`)
	params := map[string]string{"mac": delayTestMAC, "enabled": "true"}
	started := time.Now()
	on := actionDeviceSQMSet(dir, params)
	t.Logf("cold SQM elapsed=%s result=%+v", time.Since(started), on)
	dm, ok, err := rulesStore.limitDeviceAndSlot(dir, delayTestMAC)
	if !on.OK || on.Status != actionStatusVerified || on.stepState("down") != actionStepVerified || on.stepState("up") != actionStepVerified ||
		err != nil || !ok || anyToRuleInt(dm["mark_id"]) < 1 || !anyToRuleBool(dm["sqm_enabled"]) {
		t.Fatalf("cold start: %+v disk=%+v error=%v calls=%q", on, dm, err, aqCalls(t, dir))
	}
	params["enabled"] = "false"
	off := actionDeviceSQMSet(dir, params)
	dm, ok, err = rulesStore.limitDeviceAndSlot(dir, delayTestMAC)
	calls := aqCalls(t, dir)
	if !off.OK || err != nil || !ok || anyToRuleInt(dm["mark_id"]) != 0 || anyToRuleBool(dm["sqm_enabled"]) ||
		!strings.Contains(calls, "tc remove ") || !strings.Contains(calls, "unmark "+delayTestMAC) {
		t.Fatalf("clear: %+v disk=%+v error=%v calls=%q", off, dm, err, calls)
	}
	if _, err := os.Stat(filepath.Join(dir, "run", "tc_action.lock")); !os.IsNotExist(err) {
		t.Fatalf("lock not released: %v", err)
	}
}

// 在真实批量提交返回之后注入回执中断。读回必须精确匹配，不能重发释放。
func TestSQM620ReleaseReceipt(t *testing.T) {
	for _, op := range []string{"delay", "sqm"} {
		for _, outcome := range []string{"committed", "unchanged", "reused", "new-owner", "new-generation", "wrong-type", "other-error", "canceled", "no-write", "lost-lock", "slow-return", "stalled", "app-pending", "ack-app-pending", "ack-new-owner", "ack-note", "pre-locked", "remove-slow"} {
			if (outcome == "slow-return" || outcome == "stalled" || outcome == "remove-slow") && op != "delay" {
				continue
			}
			t.Run(op+"/"+outcome, func(t *testing.T) {
				fields := `"delay_enabled":true,"delay_ms":20`
				key := "delay_enabled"
				if op == "sqm" {
					fields = `"sqm_enabled":true`
					key = "sqm_enabled"
				}
				dir := delayTestEnv(t, fields, `case "$1" in
    remove) if [ "`+outcome+`" = remove-slow ]; then sleep 22 || exit 77;fi;echo LIMIT_VERIFY=verified ;;
    set_sqm) echo SQM_APPLY_MODE="$4"; if [ "$4" = on ]; then echo SQM_QDISC=fq;echo SQM_QDISC_UP=fq;fi ;;
    set_delay) echo DELAY_APPLY_MODE=full; echo DELAY_VERIFY=verified ;;
    *) exit 1 ;;
esac`)
				for _, name := range []string{"hnc_json", "json_guard.sh", "json_set.sh", "json_set_batch.sh"} {
					b, err := os.ReadFile(filepath.Join("..", "..", "bin", name))
					if err != nil {
						t.Fatal(err)
					}
					if name == "json_set_batch.sh" {
						name += ".real"
					}
					writeStub(t, dir, name, string(b))
				}
				writeStub(t, dir, "json_set_batch.sh", `
[ "$1" = release-device ] || exit 71
echo "release $2 $3" >> "$HNC_DIR/run/calls.log"
outcome=`+outcome+`
case "$outcome" in
 unchanged) exit 124 ;;
 no-write) exit 0 ;;
 pre-locked) mkdir "$HNC_DIR/run/json.lock" || exit 65; echo "$PPID" >"$HNC_DIR/run/json.lock/pid"; exit 124 ;;
esac
sh "$HNC_DIR/bin/json_set_batch.sh.real" "$@" || exit 69
case "$outcome" in
 reused) sh "$HNC_DIR/bin/json_set.sh" device aa:bb:cc:00:00:09 mark_id 5 || exit 68 ;;
 new-owner) sh "$HNC_DIR/bin/json_set.sh" device "$2" app_qos true || exit 67 ;;
 new-generation) echo wlan2 > "$HNC_DIR/run/hnc_state" ;;
 wrong-type) sed 's/"mark_id"[ ]*:[ ]*0/"mark_id":"0"/' "$HNC_DIR/data/rules.json" > "$HNC_DIR/data/copy" && mv "$HNC_DIR/data/copy" "$HNC_DIR/data/rules.json" || exit 66 ;;
 other-error) exit 1 ;;
 canceled) exit 125 ;;
 lost-lock) mkdir "$HNC_DIR/run/json.lock" || exit 65; echo "$PPID" >"$HNC_DIR/run/json.lock/pid" ;;
 slow-return) sleep 11; exit 0 ;;
 remove-slow) exit 0 ;;
 stalled) sleep 180; exit 77 ;;
 app-pending|ack-app-pending) echo "wlan2 5" >"$HNC_DIR/run/app_qos.pending" || exit 64
        [ "$outcome" = app-pending ] || exit 0 ;;
 ack-new-owner) sh "$HNC_DIR/bin/json_set.sh" device "$2" app_qos true || exit 63; exit 0 ;;
 ack-note) sh "$HNC_DIR/bin/json_set.sh" device "$2" note hello || exit 62; exit 0 ;;
esac
exit 124
`)
				var r actionResp
				if op == "delay" {
					r = actionDelayClear(dir, map[string]string{"mac": delayTestMAC})
				} else {
					r = actionDeviceSQMSet(dir, map[string]string{"mac": delayTestMAC, "enabled": "false"})
				}
				log := aqCalls(t, dir)
				if strings.Count(log, "release ") != 1 {
					t.Fatalf("release count %+v %q", r, log)
				}
				root, err := readControlRules(dir, nil)
				if err != nil {
					t.Fatal(err)
				}
				dm, used, err := inspectDeviceSlots(root, delayTestMAC)
				if err != nil || dm == nil {
					t.Fatalf("state: %+v %v", dm, err)
				}
				t.Logf("release=%s reply=%+v mark=%v active=%v", outcome, r, dm["mark_id"], dm[key])
				late := outcome == "committed" || outcome == "stalled"
				if late || outcome == "slow-return" || outcome == "ack-note" || outcome == "remove-slow" {
					if !r.OK || anyToRuleInt(dm["mark_id"]) != 0 || anyToRuleBool(dm[key]) ||
						(late && r.stepState("readback") != actionStepVerified) ||
						(!late && r.stepState("readback") == actionStepVerified) ||
						(outcome == "ack-note" && dm["note"] != "hello") ||
						strings.Contains(log, "iptables mark ") {
						t.Fatalf("release was not settled correctly: %+v %s", r, log)
					}
					return
				}
				if r.OK {
					t.Fatalf("unverified release: %+v %q", r, log)
				}
				switch outcome {
				case "pre-locked":
					pending, e := os.ReadFile(filepath.Join(dir, "run", "tc_restore_pending"))
					_, local := os.Stat(filepath.Join(dir, "run", "tc_delay_5"))
					if e != nil || strings.TrimSpace(string(pending)) != "limit" || !os.IsNotExist(local) || r.Status != actionStatusPartial || r.stepState("rollback") != actionStepFailed ||
						strings.Contains(log, "iptables mark ") || strings.Contains(log, "tc set_delay ") || strings.Contains(log, "tc set_sqm wlan2 5 on") ||
						anyToRuleInt(dm["mark_id"]) != 5 || !anyToRuleBool(dm[key]) {
						t.Fatalf("unresolved lock: result=%+v global=%q %v local=%v calls=%q", r, pending, e, local, log)
					}
				case "unchanged", "no-write":
					if anyToRuleInt(dm["mark_id"]) != 5 || !anyToRuleBool(dm[key]) {
						t.Fatalf("original state lost: %+v", dm)
					}
				case "reused":
					if !used[5] || strings.Contains(log, "iptables mark ") {
						t.Fatalf("mark reused: %+v %s", root, log)
					}
				case "new-owner", "ack-new-owner":
					if !anyToRuleBool(dm["app_qos"]) {
						t.Fatalf("changed by other owner: %+v", dm)
					}
				case "wrong-type":
					if dm["mark_id"] != "0" {
						t.Fatalf("type fault not staged: %+v", dm)
					}
				}
			})
		}
	}
}

// 编号已写入、队列尚未建立的重试。真实提交规则，模拟双向建类和读回
// 比已有队列多用两秒的情况。禁止重新分配，禁止将原有编号当作新建回收。
func TestDelayRetry620ColdBareMID(t *testing.T) {
	dir := delayTestEnv(t, `"limit_enabled":false,"ip":"192.168.43.5"`, `
[ "$1:$3" = set_delay:5 ] || exit 77
if [ "$4:$5:$6" = 0:0:0 ]; then
    echo DELAY_APPLY_MODE=none
else
    sleep 47 || exit 77
    echo DELAY_APPLY_MODE=full
fi
echo DELAY_VERIFY=verified`)
	for _, name := range []string{"hnc_json", "json_set.sh", "json_set_batch.sh"} {
		body, err := os.ReadFile(filepath.Join("..", "..", "bin", name))
		if err != nil {
			t.Fatal(err)
		}
		writeStub(t, dir, name, string(body))
	}
	started := time.Now()
	r := actionDelaySet(dir, delayParams(delayTestMAC))
	log := aqCalls(t, dir)
	t.Logf("rebind delay elapsed=%s result=%+v calls=%q", time.Since(started), r, log)
	dm, ok, err := rulesStore.limitDeviceAndSlot(dir, delayTestMAC)
	if !r.OK || r.Status != actionStatusVerified || !ok || err != nil || anyToRuleInt(dm["mark_id"]) != 5 || !anyToRuleBool(dm["delay_enabled"]) ||
		!strings.HasPrefix(log, "iptables mark ") || strings.Count(log, "tc set_delay ") != 1 || strings.Contains(log, "unmark") {
		t.Fatalf("cold rebind: %+v disk=%+v error=%v calls=%q", r, dm, err, log)
	}
}

// 当策略配置尚未变更，但另一个应用队列在解除打标和提交之间接管时，
// 两个写入通道都不能清空原编号，也不能按旧编号回放。
func TestSQM620OwnerBeforeCommit(t *testing.T) {
	for _, mode := range []string{"native", "compat"} {
		t.Run(mode, func(t *testing.T) {
			dir := delayTestEnv(t, `"sqm_enabled":true`, "exit 77")
			if mode == "native" {
				writeStub(t, dir, "hnc_constants.sh", "")
			}
			if useNativeDataplane(dir) != (mode == "native") {
				t.Fatal("unexpected mode")
			}
			d, r := startInteractiveDelayChange(dir, delayTestMAC)
			if d == nil {
				t.Fatal(r)
			}
			d.iface = "wlan2"
			d.unmarked = true
			writeFileT(t, filepath.Join(dir, "run", "app_qos.pending"), "wlan2 5\n")
			if err := d.writeFields(map[string]any{"mark_id": 0, "sqm_enabled": false}); err == nil {
				t.Fatal("released after takeover")
			}
			r = d.compensateSQM(actionResp{Error: "rules.json write failed"})
			dm, ok, e := rulesStore.limitDeviceAndSlot(dir, delayTestMAC)
			if !ok || e != nil || anyToRuleInt(dm["mark_id"]) != 5 || !anyToRuleBool(dm["sqm_enabled"]) || r.stepState("repair") != actionStepPending || aqCalls(t, dir) != "" {
				t.Fatalf("takeover: result=%+v disk=%+v error=%v calls=%q", r, dm, e, aqCalls(t, dir))
			}
		})
	}
}

func TestSQM620InteractiveWindows(t *testing.T) {
	dir := delayTestEnv(t, `"sqm_enabled":true`, "exit 77")
	d := delayChange{dir: dir}
	if d.queueActionBudget(20, 40, true) != 20 || d.batchSeconds(10) != 10 {
		t.Fatal("changed background timeout")
	}
	d.commandDeadline = time.Now().Add(96 * time.Second)
	if d.queueActionBudget(20, 40, true) != 40 || d.queueActionBudget(45, 60, false) != 60 || d.batchSeconds(10) != 24 {
		t.Fatal("cold interactive caps")
	}
	d.commandDeadline = time.Now().Add(65 * time.Second)
	if b := d.queueActionBudget(20, 40, true); b <= 20 || b > 26 {
		t.Fatalf("queue consumed recovery window: %d", b)
	}
	d.commandDeadline = time.Now().Add(9 * time.Second)
	if rc, _ := d.runBatch([]string{"device", delayTestMAC, "sqm_enabled", "false"}); rc != 125 || aqCalls(t, dir) != "" {
		t.Fatalf("late commit: rc=%d log=%q", rc, aqCalls(t, dir))
	}
}
