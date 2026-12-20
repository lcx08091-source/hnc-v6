package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A failed atomic replacement leaves the previous checkpoint on disk. Make
// Rename fail on one target, then restore its old contents before a new engine
// starts. This also works when the tests run as root.
func puBlockWrite630(t *testing.T, path string) func() {
	t.Helper()
	old := path + ".before"
	if err := os.Rename(path, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(old, path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPuCheckpointFailure630(t *testing.T) {
	for _, tc := range []struct {
		name, target    string
		midnight, alert bool
	}{
		{"ok", "", false, false},
		{"day", "day", false, false},
		{"state", "state", false, false},
		{"day-alert", "day", false, true},
		{"ok-midnight", "", true, false},
		{"day-midnight", "day", true, false},
		{"state-midnight", "state", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			defer clockForget(dir)
			for _, sub := range []string{"run", "data"} {
				if err := os.Mkdir(filepath.Join(dir, sub), 0700); err != nil {
					t.Fatal(err)
				}
			}
			start := time.Date(2026, 9, 30, 23, 57, 0, 0, time.FixedZone("UTC+8", 8*3600))
			const cell = "rmnet_data0"
			const MiB = 1 << 20
			f := &puFake{boot: "still-same-boot", route: cell, sim: puSIM{Slot: 1, Carrier: "A"}, ctr: map[string][2]uint64{}}
			eng := newPuEngine(dir, f.env())
			plan := "0.09375" // 96 MiB, warning at 86.4 MiB.
			if tc.alert {
				plan = "0.0625"
			} // Run the alert state writer during a failed day flush.
			if r := actionPhoneUsageSetAt(dir, map[string]string{"billing_day": "1", "use_netstats": "off", "warn_percent": "90", "plan_sim1_gb": plan}, start); !r.OK {
				t.Fatal(r)
			}
			var now time.Time
			sample := func(minutes int, cumulative uint64) {
				t.Helper()
				now = start.Add(time.Duration(minutes) * time.Minute)
				f.ctr[cell] = [2]uint64{1024 + cumulative*MiB, 0}
				if eng.tick(now) == nil {
					t.Fatal("sample failed")
				}
				eng.flush(now)
			}
			sample(0, 0)
			sample(1, 20)
			restore := func() {}
			switch tc.target {
			case "day":
				restore = puBlockWrite630(t, puDayPath(dir, "20260930"))
			case "state":
				restore = puBlockWrite630(t, puStatePath(dir))
			}
			sample(2, 80)
			if tc.alert {
				eng.checkAlerts(now)
			}
			if tc.midnight {
				sample(3, 82)
			}
			restore()
			// A different process begins on the same kernel boot. There was no
			// additional traffic between the last observation and restart.
			eng = newPuEngine(dir, f.env())
			if tc.midnight {
				sample(4, 85)
			} else {
				sample(2, 80)
			}
			// Confirm recovery also survives the next successful flush and restart.
			eng = newPuEngine(dir, f.env())
			if tc.midnight {
				sample(5, 85)
			} else {
				sample(2, 80)
			}
			totals := func(date string) uint64 {
				day, _ := puLoadDay(dir, date)
				v := day.Cell["1|A"]
				return v[0] + v[1]
			}
			sep, oct := totals("20260930"), totals("20261001")
			wantOct, wantCycle := uint64(0), uint64(80*MiB)
			if tc.midnight {
				wantOct, wantCycle = 5*MiB, 5*MiB
			}
			used := eng.report("cycle", now)["by_sim"].([]map[string]any)[0]["cycle_used"]
			fired := eng.checkAlerts(now)
			t.Logf("September=%d October=%d cycle=%v new alerts=%d", sep, oct, used, fired)
			if sep != 80*MiB || oct != wantOct || used != wantCycle {
				t.Errorf("want September=%d October=%d cycle=%d", 80*MiB, wantOct, wantCycle)
			}
			if !tc.alert && fired != 0 {
				t.Errorf("false quota alert: %+v", f.alrts)
			}
		})
	}
}

// 未能保存整笔快照时，不允许推进日账或完成校准。下次采样能够恢复，
// 且正式状态中保留的旧快照不能覆盖之后恢复的有效日账。
func TestPuCheckpointStage630(t *testing.T) {
	dir, e, _, _ := usageDual630(t)
	before := calNow.Add(-2 * time.Minute)
	e.flush(before)
	pending := puStatePath(dir) + ".pending"
	if err := os.Mkdir(pending, 0700); err != nil {
		t.Fatal(err)
	}
	e.env.readNetDev = func() ([]byte, error) {
		return fakeNetDev(map[string][2]uint64{"rmnet_data0": {1 + mib, 0}}), nil
	}
	if r := actionPhoneUsageSetAt(dir, map[string]string{"anchor_sim2_gb": "2.5"}, before.Add(time.Minute)); r.OK || r.Error != "usage_unavailable" {
		t.Fatalf("partial save: %+v", r)
	}
	if _, err := os.Stat(puConfigPath(dir)); !os.IsNotExist(err) {
		t.Fatalf("unexpected config: %v", err)
	}
	if _, ok := puLoadDay(dir, "20260930"); ok {
		t.Fatal("daily usage moved ahead of checkpoint")
	}
	if err := os.Remove(pending); err != nil {
		t.Fatal(err)
	}
	e.tick(calNow)
	e.flush(calNow)
	if _, err := os.Stat(pending); !os.IsNotExist(err) {
		t.Fatalf("unresolved checkpoint: %v", err)
	}
	d, ok := puLoadDay(dir, "20260930")
	if !ok || d.Cell["2|B"][0] != mib {
		t.Fatalf("retry: %+v", d)
	}
	d.Cell["2|B"] = [2]uint64{3 * mib, 0}
	if err := puSaveDay(dir, d); err != nil {
		t.Fatal(err)
	}
	after := newPuEngine(dir, e.env)
	after.tick(calNow)
	after.flush(calNow)
	if d, ok := puLoadDay(dir, "20260930"); !ok || d.Cell["2|B"][0] != 3*mib {
		t.Fatalf("replayed an already committed snapshot: %+v", d)
	}
}

func TestPuCheckpointInvalid630(t *testing.T) {
	dir, e, _, _ := usageDual630(t)
	e.flush(calNow)
	path := puStatePath(dir) + ".pending"
	for _, bad := range []string{"{", `{"pending_days":[{"date":"../other"}]}`} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		restart := newPuEngine(dir, e.env)
		if restart.tick(calNow) != nil || restart.lastErr == "" {
			t.Fatal("corrupt pending state consumed")
		}
		restart.flush(calNow)
		if b, err := os.ReadFile(path); err != nil || string(b) != bad {
			t.Fatalf("unreadable checkpoint overwritten: %q %v", b, err)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if restart := newPuEngine(dir, e.env); restart.tick(calNow) == nil {
		t.Fatal("valid prior checkpoint not usable")
	}
}
