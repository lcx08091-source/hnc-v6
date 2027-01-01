package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hnc.io/dpid/alert"
)

// The Android 14 fixture deliberately has twice as many bytes in Dev as Xt.
// A cut between the two sections would otherwise create a false 5 GiB alert.
func TestCalibrationIncompleteRead630(t *testing.T) {
	for _, fault := range []string{"full-exit", "full-marker", "mixed-case", "java-error", "unable", "full-parser", "uid-exit"} {
		t.Run(fault, func(t *testing.T) {
			dir := t.TempDir()
			defer clockForget(dir)
			for _, sub := range []string{"run", "data"} {
				if err := os.Mkdir(filepath.Join(dir, sub), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if r := actionPhoneUsageSetAt(dir, map[string]string{
				"plan_sim1_gb": "5", "warn_percent": "80", "use_netstats": "prefer",
			}, calNow); !r.OK {
				t.Fatal(r)
			}
			var sent int
			pu := newPuEngine(dir, puEnv{emitAlert: func(alert.Alert) error { sent++; return nil }})
			env := fakeCalEnv(t, "android14_full.txt")
			original := env.run
			env.run = func(d time.Duration, name string, args ...string) (string, error) {
				out, err := original(d, name, args...)
				if name != "dumpsys" || len(args) != 2 || args[0] != "netstats" {
					return out, err
				}
				if args[1] == "--uid" && fault == "uid-exit" {
					return out, errors.New("failed after data")
				}
				if args[1] == "--full" {
					prefix, _, ok := strings.Cut(out, "Xt stats:")
					if !ok {
						t.Fatal("missing Xt fixture")
					}
					switch fault {
					case "full-exit":
						return prefix, errors.New("output truncated")
					case "full-marker":
						return prefix + "\n*** SERVICE 'netstats' DUMP TIMEOUT ***\n", nil
					case "mixed-case":
						return prefix + "\n *** service 'netstats' dump timeout ***\n", nil
					case "java-error":
						return prefix + "\nError dumping service netstats\n\tat test.fake\n", nil
					case "unable":
						return prefix + "\nUnable to dump netstats\n", nil
					case "full-parser":
						return prefix + strings.Repeat("a", (4<<20)+1), nil
					}
				}
				return out, err
			}
			c := calInstall(dir, env)
			defer func() { calReg.mu.Lock(); delete(calReg.m, dir); calReg.mu.Unlock() }()
			c.check(calNow, pu)
			r := c.result()
			if r == nil {
				t.Fatal("missing report")
			}
			initial := pu.checkAlerts(calNow)
			rows := []map[string]any{{"slot": 1, "cycle_used": uint64(123)}}
			resp := map[string]any{}
			puCalAttach(calSnapshot(dir), puLoadConfig(dir), calCycle, calNow, resp, rows)
			if initial != 0 || sent != 0 {
				t.Errorf("false plan alert after %s: initial=%d sent=%d", fault, initial, sent)
			}
			if fault == "uid-exit" {
				if !r.NetstatsOK || r.NetstatsTetherTotal != nil || r.Hotspot != nil || rows[0]["cycle_used"] != uint64(calSlot1Cyc) {
					t.Errorf("failed UID dump crossed into the independent cellular source: tether=%v used=%v", r.NetstatsTetherTotal, rows[0]["cycle_used"])
				}
			} else if r.NetstatsOK || resp["primary_source"] != "hnc" || rows[0]["cycle_used"] != uint64(123) {
				t.Errorf("failed --full selected as cycle amount: ok=%t source=%v used=%v", r.NetstatsOK, resp["primary_source"], rows[0]["cycle_used"])
			}

			c.env.run = original
			c.check(calNow, pu)
			resp = map[string]any{}
			puCalAttach(calSnapshot(dir), puLoadConfig(dir), calCycle, calNow, resp, rows)
			if resp["primary_source"] != "netstats" || rows[0]["cycle_used"] != uint64(calSlot1Cyc) || c.result().NetstatsTetherTotal == nil {
				t.Errorf("next complete reading did not recover: source=%v used=%v", resp["primary_source"], rows[0]["cycle_used"])
			}
		})
	}
}

func TestCalibrationCycleBounds630(t *testing.T) {
	in := calTestInput(t, "android10_sinceboot.txt", 1)
	if r := calCompute(in); calUsable(&r, calCycle, calNow) {
		t.Error("boot-only counters substituted for a cycle starting before this boot")
	}
	in.BootTime = calCycle.Add(-time.Hour).Unix()
	r := calCompute(in)
	if !calUsable(&r, calCycle, calNow) {
		t.Error("boot already covered the entire cycle")
	}
	if calUsable(&r, calCycle, calNow.Add(-time.Hour)) {
		t.Error("clock rollback reused a future reading")
	}
	in.BootTime = 0
	for _, k := range in.Xt.Keys {
		for len(k.Buckets) != 0 && k.Buckets[0].St <= calCycle.Unix() {
			k.Buckets = k.Buckets[1:]
		}
	}
	if partial := calCompute(in); calUsable(&partial, calCycle, calNow) {
		t.Error("boot time unknown and no bucket covers cycle start")
	}
}

func TestCalibrationRetiredSubscription630(t *testing.T) {
	subs := calParseSiminfo(calSiminfo)
	for _, id := range []int{2, 17} {
		if slot, _, _ := calMapSlot(nsIdent{SubID: id, Subscriber: "460009"}, subs); slot != 0 {
			t.Errorf("inactive subscription %d assigned to current same-carrier slot %d", id, slot)
		}
	}
}

func TestCalibrationChangedHotspot630(t *testing.T) {
	uid := loadFixture(t, "android13_uid.txt", keepTether)
	now := calNow.Unix()
	base := calSnap{T: now - 4*3600, HsIface: "wlan2", HsIfindex: 3, HsOK: true, HsBytes: 20 * mib}
	cur := calSnap{T: now, HsIface: "wlan2", HsIfindex: 3, HsOK: true, HsBytes: 64 * mib}
	// Real runtime state decoder, no access to a host interface.
	dir := t.TempDir()
	writeFileT(t, filepath.Join(dir, "run", "hnc_state"), "INACTIVE\n")
	panel := &server{hncDir: dir}
	c := calibrator{env: calEnv{hotspotIface: panel.currentHotspotIface,
		readNetDev: func() ([]byte, error) { return nil, nil }}}
	for _, mid := range []calSnap{
		c.takeSnap(calNow.Add(-30 * time.Minute)),
		{T: now - 1800, HsIface: "wlan1", HsIfindex: 9, HsOK: true},
		{T: now - 1800, HsIface: "wlan2", HsIfindex: 3, HsOK: true, HsBytes: 2 * mib},
	} {
		r := calResult{WindowFull: true}
		calMergeOffload(&r, calLiveWindow([]calSnap{base, mid}, cur, uid))
		if calShouldAutoPromote("auto", &r, calCellSim{}, 0) {
			t.Errorf("cross-interface/reset gap promoted system counters as hardware bypass: %+v", mid)
		}
	}
	c.env.hotspotIface = func() string { return "wlan2" }
	c.env.readNetDev = func() ([]byte, error) { return nil, errors.New("counter unavailable") }
	transient := c.takeSnap(calNow.Add(-30 * time.Minute))
	if w := calLiveWindow([]calSnap{base, transient}, cur, uid); w == nil || w.HotspotGapPct == nil || *w.HotspotGapPct != 50 {
		t.Errorf("transient same-interface read discarded usable deltas: %+v", w)
	}
	// A later contiguous interval is usable without waiting for old snapshots to age out.
	switchOver := calSnap{T: now - 3*3600, HsIface: "wlan1", HsOK: true}
	restarted := calSnap{T: now - 2*3600, HsIface: "wlan2", HsIfindex: 3, HsOK: true, HsBytes: 20 * mib}
	w := calLiveWindow([]calSnap{base, switchOver, restarted}, cur, uid)
	if w == nil || w.From != restarted.T || w.HotspotGapPct == nil || *w.HotspotGapPct != 0 {
		t.Errorf("later continuous hotspot window not used: %+v", w)
	}
}
