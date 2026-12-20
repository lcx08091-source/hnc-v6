package main

import (
	"fmt"
	"hnc.io/dpid/alert"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUsage630RawAnchor(t *testing.T) {
	for _, mode := range []string{"off", "auto", "prefer"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			for _, d := range []string{"run", "data"} {
				if err := os.Mkdir(filepath.Join(dir, d), 0700); err != nil {
					t.Fatal(err)
				}
			}
			defer clockForget(dir)
			var rx uint64 = 1
			var alerts []alert.Alert
			eng := newPuEngine(dir, puEnv{
				readNetDev: func() ([]byte, error) {
					return []byte(fmt.Sprintf("rmnet_data0: %d 1 0 0 0 0 0 0 0 1 0 0 0 0 0 0\n", rx)), nil
				},
				sim:       func() puSIM { return puSIM{Slot: 1, Carrier: "A"} },
				bootID:    func() string { return "boot" },
				emitAlert: func(a alert.Alert) error { alerts = append(alerts, a); return nil },
				alertsOn:  func() bool { return true },
			})
			prev := puEng.Swap(eng)
			defer puEng.Store(prev)
			start := calNow.Add(-time.Minute * 4)
			if eng.tick(start) == nil {
				t.Fatal("initial failed")
			}
			rx += 100 * mib
			if eng.tick(start.Add(time.Minute))["cell"][0] != 100*mib {
				t.Fatal("second tick failed")
			}
			// Carrier's reading includes exactly one GiB transferred AFTER last local sample, BEFORE this entry.
			rx += puGiB
			at := start.Add(time.Minute + 50*time.Second)
			if ar := actionPhoneUsageSetAt(dir, map[string]string{"use_netstats": mode, "plan_sim1_gb": "4", "warn_percent": "80", "anchor_sim1_gb": "3.5"}, at); !ar.OK {
				t.Fatal(ar)
			}
			cfg := puLoadConfig(dir)
			t.Log("saved base", cfg.AnchorBase["1"], "netdev billable bytes at anchor", rx-1)
			rx += 128 * mib
			now := start.Add(2 * time.Minute)
			eng.tick(now)
			panel := eng.report("cycle", now)["by_sim"].([]map[string]interface{})[0]
			n := eng.checkAlerts(now)
			t.Log("mode", mode, "used", panel["cycle_used"], "expected", uint64(3.5*puGiB+128*mib), "alerts", alerts)
			if panel["cycle_used"] != uint64(3.5*puGiB+128*mib) || n != 1 || alerts[0].Extra["level"] != "warn" {
				t.Error("pre-anchor data double counted")
			}
		})
	}
}

// 两卡同一时刻采一次。保存套餐、清除、输入被拒绝均不额外采样。
func TestUsage630AnchorReads(t *testing.T) {
	dir, e, _, _ := usageDual630(t)
	reads := 0
	e.env.readNetDev = func() ([]byte, error) {
		reads++
		return []byte("rmnet_data0: 1025 1 0 0 0 0 0 0 0 1 0 0 0 0 0 0\n"), nil
	}
	e.env.upstreamInfo = func() puUpInfo { t.Fatal("manual calibration invoked ip"); return puUpInfo{} }
	e.env.simProbe = func() puSIMProbe { t.Fatal("manual calibration invoked dumpsys"); return puSIMProbe{} }
	save := func(values map[string]string, ok bool, wantReads int) {
		t.Helper()
		r := actionPhoneUsageSetAt(dir, values, calNow)
		if r.OK != ok || reads != wantReads {
			t.Fatalf("values=%v result=%v, read %d times, want %d", values, r, reads, wantReads)
		}
	}
	save(map[string]string{"plan_sim1_gb": "10"}, true, 0)
	save(map[string]string{"anchor_sim1_gb": "2", "anchor_sim2_gb": "NaN"}, false, 0)
	save(map[string]string{"anchor_sim1_gb": "2", "anchor_sim2_gb": "3"}, true, 1)
	if got := puLoadConfig(dir).AnchorBase["2"]; got != 1024 {
		t.Fatalf("anchor base %d / 1024", got)
	}
	saved := func() string {
		b, err := os.ReadFile(puConfigPath(dir))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	old := saved()
	e.env.readNetDev = func() ([]byte, error) { reads++; return nil, os.ErrPermission }
	save(map[string]string{"plan_sim2_gb": "50", "anchor_sim2_gb": "4"}, false, 2)
	e.env.readNetDev = func() ([]byte, error) { reads++; return []byte("truncated"), nil }
	save(map[string]string{"anchor_sim1_gb": "7"}, false, 3)
	if old != saved() {
		t.Fatal("failed reading changed the configuration")
	}
	save(map[string]string{"anchor_sim1_gb": "clear", "anchor_sim2_gb": "-1"}, true, 3)
}

// 录入后同名接口重建，新增流量从新接口的零点开始，不能再减去旧接口的欠采量。
func TestUsage630AnchorRecreatedIface(t *testing.T) {
	dir, e, _, _ := usageDual630(t)
	ifindex := 5
	rx, tx := uint64(puGiB+1), uint64(0)
	e.env.ifindex = func(string) int { return ifindex }
	e.env.readNetDev = func() ([]byte, error) {
		return fakeNetDev(map[string][2]uint64{"rmnet_data0": {rx, tx}}), nil
	}
	if r := actionPhoneUsageSetAt(dir, map[string]string{"anchor_sim2_gb": "3.5"}, calNow.Add(-time.Minute)); !r.OK {
		t.Fatal(r)
	}
	ifindex, rx, tx = 9, 12*mib, 1
	e.tick(calNow)
	want := uint64(3.5*puGiB + 12*mib + 1)
	r := e.report("cycle", calNow)["by_sim"].([]map[string]interface{})[1]
	if r["cycle_used"] != want || r["total"] != uint64(puGiB+12*mib+1) {
		t.Fatalf("old + new usage after recreation: %+v", r)
	}
}
