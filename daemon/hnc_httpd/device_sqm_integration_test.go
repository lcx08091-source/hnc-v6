package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSQMDeferredAcrossDelay(t *testing.T) {
	for _, cancel := range []bool{true, false} {
		dir := delayHTTPEnv(t)
		p := map[string]string{"mac": delayTestMAC, "enabled": "true"}
		r := actionDeviceSQMSet(dir, p)
		if !r.OK || r.Status != actionStatusPendingSync || r.stepState("sqm") != actionStepPending {
			t.Fatalf("defer: %+v", r)
		}
		if cancel {
			p["enabled"] = "false"
			mustOK(t, actionDeviceSQMSet(dir, p), "cancel deferred SQM")
		}
		if _, err := os.Stat(filepath.Join(dir, "run", "tc.log")); !os.IsNotExist(err) {
			t.Fatal("deferred setting touched tc")
		}
		r = actionDelayClear(dir, p)
		if !r.OK {
			t.Fatalf("clear: %+v", r)
		}
		for _, dev := range []string{"wlan2", "ifb0"} {
			q := delayRead(t, dir, "tc-"+dev+".leaf")
			if strings.HasPrefix(q, "cake") == cancel || strings.Contains(q, "delay 10ms") {
				t.Fatalf("cancel=%v %s got %q", cancel, dev, q)
			}
		}
		dm, _, err := rulesStore.GetDeviceMap(dir, delayTestMAC)
		if err != nil || anyToRuleBool(dm["sqm_enabled"]) == cancel || anyToRuleBool(dm["delay_enabled"]) {
			t.Fatalf("cancel=%v state=%+v %v", cancel, dm, err)
		}
	}
}

func TestClearDelayRestoresOnlyDownlinkSQM(t *testing.T) {
	dir := delayHTTPEnv(t)
	p := map[string]string{"mac": delayTestMAC, "enabled": "true"}
	if r := actionDeviceSQMSet(dir, p); !r.OK || r.Status != actionStatusPendingSync {
		t.Fatalf("defer SQM: %+v", r)
	}
	writeFileT(t, filepath.Join(dir, "tc-wlan2.no-redirect"), "")
	r := delayRequest(t, newServer(dir), "delay_clear")
	dm, _, err := rulesStore.GetDeviceMap(dir, delayTestMAC)
	if err != nil || anyToRuleBool(dm["delay_enabled"]) || !anyToRuleBool(dm["sqm_enabled"]) ||
		!strings.HasPrefix(delayRead(t, dir, "tc-wlan2.leaf"), "cake") ||
		!strings.HasPrefix(delayRead(t, dir, "tc-ifb0.leaf"), "netem delay 0ms") {
		t.Fatalf("unexpected queues after clear: %+v %v", dm, err)
	}
	if !r.OK || r.Status != actionStatusPartial || r.stepState("delay") != actionStepVerified ||
		r.stepState("sqm") != actionStepPartial || r.stepState("down") != actionStepApplied ||
		r.stepState("up") != actionStepUnsupported {
		t.Fatalf("clear and SQM restoration must be reported separately: %+v", r)
	}
}

func TestSQMHTTPPartialAndRecovery(t *testing.T) {
	dir := delayHTTPEnv(t)
	p := map[string]string{"mac": delayTestMAC, "enabled": "true"}
	mustOK(t, actionDelayClear(dir, p), "clear initial delay")
	flag := filepath.Join(dir, "tc-wlan2.no-redirect")
	writeFileT(t, flag, "")
	r := actionDeviceSQMSet(dir, p)
	if !r.OK || r.Status != actionStatusPartial || r.stepState("up") != actionStepUnsupported || !strings.Contains(r.Detail, "cake") {
		t.Fatalf("partial: %+v", r)
	}
	if err := os.Remove(flag); err != nil {
		t.Fatal(err)
	}
	r = actionDeviceSQMSet(dir, p)
	if !r.OK || r.Status != actionStatusVerified || !strings.HasPrefix(delayRead(t, dir, "tc-ifb0.leaf"), "cake") {
		t.Fatalf("full: %+v", r)
	}
	p["enabled"] = "false"
	r = actionDeviceSQMSet(dir, p)
	if !r.OK || !strings.HasPrefix(delayRead(t, dir, "tc-ifb0.leaf"), "netem delay 0ms") {
		t.Fatalf("off: %+v", r)
	}
}

func TestSQMConflictAndBadInputs(t *testing.T) {
	for _, fields := range []string{`"app_qos":true`, `"limit_enabled":true`} {
		dir := delayTestEnv(t, fields, "exit 1")
		if !strings.Contains(fields, "app_qos") {
			writeFileT(t, filepath.Join(dir, "data", "app_limits.flat"), delayTestMAC+" video 2\n")
		}
		p := map[string]string{"mac": delayTestMAC}
		if r := actionDeviceSQMSet(dir, p); r.OK || r.Error != "bad params" {
			t.Fatalf("missing enabled: %+v", r)
		}
		p["enabled"] = "true"
		if r := actionDeviceSQMSet(dir, p); r.OK || r.Error != "conflict" || aqCalls(t, dir) != "" {
			t.Fatalf("%s conflict: %+v %q", fields, r, aqCalls(t, dir))
		}
		p["enabled"] = "false"
		if r := actionDeviceSQMSet(dir, p); !r.OK || strings.Contains(aqCalls(t, dir), "tc ") {
			t.Fatalf("clear: %+v", r)
		}
	}
}

func TestSQMCompensation(t *testing.T) {
	dir := delayTestEnv(t, `"limit_enabled":true`, `echo SQM_APPLY_MODE=$4
if [ "$4" = on ]; then echo SQM_QDISC=fq_codel; echo SQM_QDISC_UP=fq_codel; fi`)
	writeStub(t, dir, "json_set_batch.sh", "exit 1")
	p := map[string]string{"mac": delayTestMAC, "enabled": "true"}
	r := actionDeviceSQMSet(dir, p)
	if r.OK || r.stepState("rollback") != actionStepCompensated || !strings.Contains(aqCalls(t, dir), "tc set_sqm wlan2 5 off") {
		t.Fatalf("save failure: %+v %q", r, aqCalls(t, dir))
	}
}

func TestSQMNativeReplay(t *testing.T) {
	dir := delayTestEnv(t, `"sqm_enabled":true`, "echo SQM_APPLY_MODE=on; echo SQM_QDISC=cake; echo SQM_QDISC_UP=cake")
	writeFileT(t, filepath.Join(dir, "data", "devices.json"), `{"`+delayTestMAC+`":{"online":true,"ip":"192.168.43.5","iface":"wlan2"}}`)
	if err := replayNativeSQM(dir, []string{"wlan2"}, delayTestMAC, "192.168.43.5", 5); err != nil || !strings.Contains(aqCalls(t, dir), "tc set_sqm wlan2 5 on 192.168.43.5") {
		t.Fatalf("full: %v %q", err, aqCalls(t, dir))
	}
	for _, output := range []string{"exit 0", "echo SQM_APPLY_MODE=on; echo SQM_QDISC=netem_kept; echo SQM_QDISC_UP=cake", "echo SQM_APPLY_MODE=on; echo SQM_QDISC=cake", "echo SQM_APPLY_MODE=egress_only; echo SQM_QDISC=cake", "exit 12"} {
		writeStub(t, dir, "tc_manager.sh", output)
		if err := replayNativeSQM(dir, []string{"wlan2"}, delayTestMAC, "", 5); err == nil {
			t.Fatalf("misreported %s", output)
		}
	}
	dir = delayTestEnv(t, `"sqm_enabled":true,"delay_ms":15`, "exit 1")
	if err := replayNativeSQM(dir, []string{"wlan2"}, delayTestMAC, "", 5); err == nil || aqCalls(t, dir) != "" {
		t.Fatalf("touched active delay: %v %q", err, aqCalls(t, dir))
	}
}
