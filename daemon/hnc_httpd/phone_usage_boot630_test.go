package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// service.sh mounts run/ as tmpfs. A fresh empty directory models the
// visibility of those files after a device reboot, not a process restart.
func TestPuUsageColdBoot630(t *testing.T) {
	for _, tc := range []struct {
		name              string
		cold, interrupted bool
	}{
		{"service-restart", false, false},
		{"device-reboot", true, false},
		{"interrupted-service-restart", false, true},
		{"interrupted-device-reboot", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			defer clockForget(dir)
			run := filepath.Join(dir, "run")
			if err := os.Mkdir(run, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(filepath.Join(dir, "data"), 0700); err != nil {
				t.Fatal(err)
			}
			start := calNow.Add(-5 * time.Minute)
			const iface = "rmnet_data0"
			f := &puFake{boot: "boot-A", route: iface, sim: puSIM{Slot: 1, Carrier: "A"}, ctr: map[string][2]uint64{iface: {1, 0}}}
			e := newPuEngine(dir, f.env())
			if r := actionPhoneUsageSetAt(dir, map[string]string{"billing_day": "1", "use_netstats": "off", "plan_sim1_gb": "0.0625"}, start); !r.OK {
				t.Fatal(r)
			}
			sample := func(at time.Time, v uint64) {
				t.Helper()
				f.ctr[iface] = [2]uint64{v, 0}
				if e.tick(at) == nil {
					t.Fatal("sample failed")
				}
				e.flush(at)
			}
			sample(start, 1)
			prev := uint64(80 * mib)
			sample(start.Add(time.Minute), 1+prev)
			if n := e.checkAlerts(start.Add(time.Minute)); n != 1 {
				t.Fatalf("initial alerts=%d", n)
			}
			if tc.interrupted {
				restore := puBlockWrite630(t, puDayPath(dir, start.Format("20060102")))
				prev += 40 * mib
				sample(start.Add(2*time.Minute), 1+prev)
				restore()
			}
			const extra = 8 * mib
			counter := 1 + prev + extra
			if tc.cold {
				if err := os.Rename(run, run+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(run, 0700); err != nil {
					t.Fatal(err)
				}
				f.boot = "boot-B"
				counter = extra
			}
			e = newPuEngine(dir, f.env())
			sample(calNow, counter)
			used := e.report("cycle", calNow)["by_sim"].([]map[string]any)[0]["cycle_used"]
			n := e.checkAlerts(calNow)
			t.Logf("cycle_used=%v want=%d repeated_alerts=%d", used, prev+extra, n)
			if n != 0 || used != prev+extra {
				t.Errorf("recovery lost usage or repeated a settled alert")
			}
		})
	}
}

// 正常采样只更新 run 和当天日账，低频的冷启动标记不可随每分钟采样反复替换。
// boot_id 读取暂时失败时，以可见的接口差分继续，避免收取整机开机累计。
func TestPuBootMarker630(t *testing.T) {
	dir, e, _, _ := usageDual630(t)
	start := calNow.Add(-2 * time.Minute)
	e.flush(start)
	path := puBootPath(dir)
	initial, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if initial.Mode().Perm() != 0600 {
		t.Fatalf("marker permissions: %o", initial.Mode().Perm())
	}
	for i := 1; i <= 3; i++ {
		e.env.readNetDev = func() ([]byte, error) {
			return fakeNetDev(map[string][2]uint64{"rmnet_data0": {1 + uint64(i)*mib, 0}}), nil
		}
		now := start.Add(time.Duration(i) * time.Minute)
		e.tick(now)
		e.flush(now)
		f, err := os.Stat(path)
		if err != nil || !os.SameFile(initial, f) || !f.ModTime().Equal(initial.ModTime()) {
			t.Fatalf("cold marker rewritten at ordinary sample %d: %v", i, err)
		}
	}
	e.env.bootID = func() string { return "" }
	e.env.readNetDev = func() ([]byte, error) { return fakeNetDev(map[string][2]uint64{"rmnet_data0": {1 + 4*mib, 0}}), nil }
	restarted := newPuEngine(dir, e.env)
	at := calNow.Add(2 * time.Minute)
	if n := restarted.tick(at)["cell"][0]; n != mib {
		t.Fatalf("unknown boot rebilled %d instead of one delta", n)
	}
	restarted.flush(at)
	if d, _ := puLoadDay(dir, "20260930"); d.Cell["2|B"][0] != 4*mib {
		t.Fatalf("ledger: %v", d.Cell)
	}
}

// 恢复上次失败的日账后，清理启动副本时如果出错，手机紧接着重启，
// 较早的恢复副本不得回滚已保存的日账。
func TestPuRebootDuringRepair630(t *testing.T) {
	dir, e, _, _ := usageDual630(t)
	rx := uint64(1)
	e.env.readNetDev = func() ([]byte, error) { return fakeNetDev(map[string][2]uint64{"rmnet_data0": {rx, 0}}), nil }
	date := calNow.Format("20060102")
	sample := func(minutes int, count uint64) {
		t.Helper()
		at := calNow.Add(time.Duration(minutes) * time.Minute)
		rx = count
		if e.tick(at) == nil {
			t.Fatal(e.lastErr)
		}
		e.flush(at)
	}
	sample(-2, 1+80*mib)
	restoreDay := puBlockWrite630(t, puDayPath(dir, date))
	sample(-1, 1+100*mib)
	restoreDay()
	restoreMarker := puBlockWrite630(t, puBootPath(dir))
	sample(0, 1+128*mib)
	restoreMarker()
	if d, ok := puLoadDay(dir, date); !ok || d.Cell["2|B"][0] != 128*mib {
		t.Fatal("retry didn't commit newer daily file")
	}
	if err := os.Rename(filepath.Join(dir, "run"), filepath.Join(dir, "old")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "run"), 0700); err != nil {
		t.Fatal(err)
	}
	e.env.bootID = func() string { return "new-phone-boot" }
	e = newPuEngine(dir, e.env)
	sample(1, 8*mib)
	if d, ok := puLoadDay(dir, date); !ok {
		t.Fatal("missing daily ledger after reboot")
	} else if d.Cell["2|B"][0] != 136*mib {
		t.Fatalf("daily ledger after cold restart: %d, want 136 MiB", d.Cell["2|B"][0])
	}
}
