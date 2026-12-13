package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDelayDeviceStatus(t *testing.T) {
	dir := t.TempDir()
	netRoot := filepath.Join(dir, "sys")
	t.Setenv("HNC_SYS_NET", netRoot)
	for _, p := range []string{filepath.Join(netRoot, "wlan2"), filepath.Join(dir, "run")} {
		if err := os.MkdirAll(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	writeFileT(t, filepath.Join(netRoot, "wlan2", "ifindex"), "6\n")
	dm := map[string]interface{}{"mark_id": 5, "delay_ms": "20", "loss_pct": 1.0, "delay_apply_mode": "full"}
	assert := func(want string, pending bool) {
		t.Helper()
		if got, p := delayDeviceStatus(dir, delayTestMAC, dm); got != want || p != pending {
			t.Fatalf("status=(%q,%v), want (%q,%v)", got, p, want, pending)
		}
	}
	path := filepath.Join(dir, "run", "tc_delay_5")
	assert("none", true)
	for _, record := range []string{"wlan2 5 20 0 1 full", "wlan2 6 22 0 1 full", "wlan2 6 20 0 1 pending", "wlan2 6 20 0 1 incomplete", "../../wlan2 6 20 0 1 full", ""} {
		writeFileT(t, path, record)
		assert("none", true)
	}
	writeFileT(t, path, "wlan2 6 20 0 1.0 egress_only\n")
	assert("egress_only", false)
	writeFileT(t, path, "wlan2 6 20 0 1 full\n")
	assert("full", false)
	dm["delay_enabled"] = false
	assert("none", true)
	writeFileT(t, path, "wlan2 6 0 0 0 none\n")
	assert("none", false)
}

func TestDelayReceipt(t *testing.T) {
	for _, out := range []string{"", "DELAY_APPLY_MODE=fuller", "DELAY_APPLY_MODE=full\nDELAY_APPLY_MODE=egress_only", "log DELAY_APPLY_MODE=full\nDELAY_VERIFY=verified"} {
		if mode, verified := delayReceipt(out); mode != "" || verified {
			t.Fatalf("%q yielded (%q,%v)", out, mode, verified)
		}
	}
	if mode, verified := delayReceipt("DELAY_APPLY_MODE=full\nDELAY_VERIFY=applied"); mode != "full" || verified {
		t.Fatal("hidden jitter was claimed verified")
	}
	if mode, verified := delayReceipt("DELAY_APPLY_MODE=egress_only\nDELAY_VERIFY=verified"); mode != "egress_only" || !verified {
		t.Fatal("could not read confirmed downlink")
	}
}
