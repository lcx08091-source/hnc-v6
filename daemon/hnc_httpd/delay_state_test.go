package main

import (
	"fmt"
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
	assert("none", true)
	writeFileT(t, filepath.Join(netRoot, "ifb0", "ifindex"), "7\n")
	writeFileT(t, filepath.Join(dir, "run", "tc_netem_ifb0.5"), "7 10 0 1\n")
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

func TestDelayRequiresLiveIFBReceipt(t *testing.T) {
	for _, tc := range []struct {
		name             string
		ms, jitter, loss int
		needs            bool
	}{
		{"one", 1, 0, 0, false}, {"loss", 1, 0, 1, true}, {"two", 2, 0, 0, true}, {"jitter", 0, 3, 0, true}, {"both", 101, 0, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := setupNativeTierTestEnv(t, "wlan2")
			t.Setenv("HNC_SYS_NET", filepath.Join(dir, "net"))
			put := func(name, text string) { writeFileT(t, filepath.Join(dir, name), text+"\n") }
			put("net/wlan2/ifindex", "5")
			put("net/ifb0/ifindex", "6")
			up := "-"
			if tc.needs {
				up = "ifb0:6"
				put("run/tc_netem_ifb0.5", fmt.Sprintf("6 %d %d %d", tc.ms/2, tc.jitter, tc.loss))
			}
			put("run/tc_netem_wlan2.5", fmt.Sprintf("5 %d %d %d", (tc.ms+1)/2, tc.jitter, tc.loss))
			put("run/tc_delay_5", fmt.Sprintf("wlan2 5 %d %d %d full %s", tc.ms, tc.jitter, tc.loss, up))
			dm := map[string]any{"mark_id": 5, "delay_ms": tc.ms, "delay_enabled": true, "jitter_ms": tc.jitter, "loss_pct": tc.loss}
			check := func(pending bool) {
				t.Helper()
				mode, p := delayDeviceStatus(dir, delayTestMAC, dm)
				if p != pending || (mode == "full") == pending {
					t.Fatalf("mode=%s pending=%t want pending=%t", mode, p, pending)
				}
			}
			check(false)
			if err := os.Remove(filepath.Join(dir, "net/ifb0/ifindex")); err != nil {
				t.Fatal(err)
			}
			check(tc.needs)
			if tc.needs {
				if err := os.Remove(filepath.Join(dir, "run/tc_netem_ifb0.5")); err != nil {
					t.Fatal(err)
				}
			}
			check(tc.needs)
			put("net/ifb0/ifindex", "7")
			if tc.needs {
				put("run/tc_netem_ifb0.5", fmt.Sprintf("7 %d %d %d", tc.ms/2, tc.jitter, tc.loss))
			}
			check(tc.needs)
			put("run/hnc_state", "IDLE")
			check(true)
		})
	}
}
