package main

import (
	"hnc.io/dpid/alert"
	"hnc.io/dpid/bytestats"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func usageDual630(t *testing.T) (string, *puEngine, *calibrator, *[]alert.Alert) {
	dir := t.TempDir()
	for _, d := range []string{"run", "data"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0700); err != nil {
			t.Fatal(err)
		}
	}
	var alerts []alert.Alert
	e := newPuEngine(dir, puEnv{
		readNetDev: func() ([]byte, error) { return []byte("rmnet_data0: 1 1 0 0 0 0 0 0 0 1 0 0 0 0 0 0\n"), nil },
		simProbe: func() puSIMProbe {
			return puSIMProbe{Active: puSIM{Slot: 2, Carrier: "B"}, Slots: map[int]puSIM{1: {Slot: 1, Carrier: "A"}, 2: {Slot: 2, Carrier: "B"}}, SlotsKnown: true, MaxSlots: 2}
		},
		bootID:    func() string { return "peer-boot" },
		alertsOn:  func() bool { return true },
		emitAlert: func(a alert.Alert) error { alerts = append(alerts, a); return nil },
	})
	prev := puEng.Swap(e)
	c := calInstall(dir, calEnv{})
	t.Cleanup(func() {
		puEng.Store(prev)
		clockForget(dir)
		calReg.mu.Lock()
		defer calReg.mu.Unlock()
		delete(calReg.m, dir)
	})
	if e.tick(calNow.Add(-3*time.Minute)) == nil {
		t.Fatal("missing initial snapshot")
	}
	return dir, e, c, &alerts
}

func usageNetstat630(id int, rx uint64, hoursAgo int64) *nsKey {
	return &nsKey{Section: "xt", History: bytestats.HistoryComplete, Idents: []nsIdent{{Type: "MOBILE", SubID: id, Metered: 1}}, UID: nsUIDAll, Set: "ALL", Tag: "0x0", BucketSec: 3600, Buckets: []nsBucket{{St: calNow.Unix() - 3600*hoursAgo, Rx: rx}}}
}
func usageCal630(day *puDay, keys ...*nsKey) *calResult {
	r := calCompute(calInput{Now: calNow, CycleStart: calCycle, Days: []*puDay{day}, Earliest: "20260831",
		Coverage: puCoverage{From: calCycle.Unix(), Through: calNow.Unix()},
		Subs:     []calSub{{SubID: 2, SlotIndex: 0, Name: "A"}, {SubID: 3, SlotIndex: 1, Name: "B"}},
		Xt:       &nsDump{Keys: keys, Sections: map[string]bool{"xt": true}, FullSec: map[string]bool{"xt": true}},
	})
	return &r
}
func TestUsage630Retired(t *testing.T) {
	dir, e, c, events := usageDual630(t)
	d := newPuDay("20260929")
	d.Cell["0|"+puUnknownSIM] = [2]uint64{puGiB, 0}
	d.Cell["2|B"] = [2]uint64{128 * mib, 0}
	if err := puSaveDay(dir, d); err != nil {
		t.Fatal(err)
	}
	if ar := actionPhoneUsageSetAt(dir, map[string]string{"plan_sim2_gb": "1", "warn_percent": "80", "use_netstats": "auto"}, calNow.Add(-time.Minute)); !ar.OK {
		t.Fatal(ar)
	}
	c.last = usageCal630(d, usageNetstat630(17, puGiB, 24), usageNetstat630(3, 128*mib, 24))
	r := e.report("cycle", calNow)
	cells := c.result().NetstatsCellBySim
	t.Logf("original netstats assigned slot=%d bytes=%d, retired slot=%d bytes=%d", cells[0].Slot, cells[0].WindowTotal, cells[1].Slot, cells[1].WindowTotal)
	if cells[0].Slot != 2 || cells[0].WindowTotal != 128*mib || cells[1].Slot != 0 || cells[1].WindowTotal != puGiB {
		t.Fatal("fixture")
	}
	n := e.checkAlerts(calNow)
	rows := r["by_sim"].([]map[string]interface{})
	t.Logf("slot2 used=%v unassigned=%v alerts=%v", rows[1]["cycle_used"], r["unattributed_cycle_bytes"], *events)
	if n != 0 || rows[1]["cycle_used"] != uint64(128*mib) || r["unattributed_cycle_bytes"] != uint64(puGiB) {
		t.Error("historical usage assigned to active sim2")
	}
}
func TestUsage630ReconciledAnchor(t *testing.T) {
	dir, e, c, events := usageDual630(t)
	d := newPuDay("20260929")
	d.Cell["0|"+puUnknownSIM] = [2]uint64{puGiB, 0}
	d.Cell["2|B"] = [2]uint64{128 * mib, 0}
	if err := puSaveDay(dir, d); err != nil {
		t.Fatal(err)
	}
	at := calNow.Add(-time.Minute)
	if ar := actionPhoneUsageSetAt(dir, map[string]string{"plan_sim2_gb": "4", "warn_percent": "80", "use_netstats": "auto", "anchor_sim2_gb": "3.5"}, at); !ar.OK {
		t.Fatal(ar)
	}
	row := func(now time.Time) map[string]interface{} {
		return e.report("cycle", now)["by_sim"].([]map[string]interface{})[1]
	}
	before := row(at)["cycle_used"]
	c.last = usageCal630(d, usageNetstat630(3, puGiB+128*mib, 24))
	after := row(calNow)["cycle_used"]
	n := e.checkAlerts(calNow)
	t.Logf("no post-anchor bytes, before=%v after=%v alerts=%v", before, after, *events)
	if n != 1 || (*events)[0].Extra["level"] != "warn" || after != before || after != uint64(3.5*puGiB) {
		t.Error("unknown pre-anchor bytes counted again after lookup")
	}
}
func TestUsage630ClearAndRenew(t *testing.T) {
	dir, e, c, _ := usageDual630(t)
	d := newPuDay("20260929")
	d.Cell["1|A"] = [2]uint64{puGiB, 0}
	d.Cell["2|B"] = [2]uint64{128 * mib, 0}
	if err := puSaveDay(dir, d); err != nil {
		t.Fatal(err)
	}
	at := calNow.Add(-time.Minute)
	apply := func(p map[string]string, now time.Time) {
		t.Helper()
		if ar := actionPhoneUsageSetAt(dir, p, now); !ar.OK {
			t.Fatal(ar)
		}
	}
	apply(map[string]string{"plan_sim1_gb": "4", "plan_sim2_gb": "5", "anchor_sim1_gb": "1.5", "anchor_sim2_gb": "3.5", "use_netstats": "prefer"}, at)
	cfg := puLoadConfig(dir)
	cfg.AnchorNsBase = map[string]uint64{"2": 128 * mib}
	raw, err := encodePhoneConfig(cfg, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(puConfigPath(dir), raw, 0600); err != nil {
		t.Fatal(err)
	}
	c.last = usageCal630(d, usageNetstat630(2, puGiB+4*mib, 24), usageNetstat630(3, 136*mib, 24))
	check := func(s1, s2 uint64) {
		t.Helper()
		r := e.report("cycle", calNow)["by_sim"].([]map[string]interface{})
		u := puCalPreferUsed(calSnapshot(dir), puLoadConfig(dir), calCycle, calNow, puAggSIM([]*puDay{d}))
		if r[0]["cycle_used"] != s1 || r[1]["cycle_used"] != s2 || u[1].Rx+u[1].Tx != s1 || u[2].Rx+u[2].Tx != s2 {
			t.Fatalf("panel=%v alerts=%v", r, u)
		}
	}
	check(1.5*puGiB, 3.5*puGiB+8*mib)
	apply(map[string]string{"anchor_sim1_gb": "-1"}, calNow)
	check(puGiB+4*mib, 3.5*puGiB+8*mib)
	apply(map[string]string{"anchor_sim1_gb": "2.5"}, calNow)
	check(2.5*puGiB, 3.5*puGiB+8*mib)
	apply(map[string]string{"anchor_sim2_gb": "3.7", "use_netstats": "off"}, calNow)
	check(2.5*puGiB, 3972844749)
	apply(map[string]string{"use_netstats": "prefer"}, calNow)
	check(2.5*puGiB, 3972844749)
}

// 存在无法映射的订阅时，即使只剩一张物理卡也不能把未知桶交给它。
// 今日另有未映射流量，还要阻止当日日账的永久合并。
func TestUsage630UnmappedSubscription(t *testing.T) {
	const today = "20260930"
	active := puSIM{Slot: 2, Carrier: "B"}
	present := map[int]puSIM{2: active}
	for _, slot := range []int{0, 1, 3} {
		r := &calResult{NetstatsOK: true, WindowFull: true, TodayDate: today, NetstatsCellBySim: []calCellSim{
			{Slot: 2, Total: puGiB + mib, TodayTotal: puGiB + mib},
			{Slot: slot, Total: puGiB, TodayTotal: puGiB},
		}}
		d := newPuDay(today)
		key := "0|" + puUnknownSIM
		d.Cell[key] = [2]uint64{puGiB, mib}
		// 归属只影响本次展示，不能在原日账上删除未知桶。
		agg := puAggSIM([]*puDay{d})
		s, carrier := puPickUniqueCellSlot(r, 2, present, true, agg)
		if raw, n := puReconcileAndStripInvalidSlots(agg, 2, s, carrier); raw != puGiB+mib || n != raw || agg[2] != nil {
			t.Errorf("other slot %d: altered unresolved bytes: %+v", slot, agg)
		}
		r.NetstatsCellBySim[1] = calCellSim{Slot: slot}
		agg = puAggSIM([]*puDay{d})
		s, carrier = puPickUniqueCellSlot(r, 2, present, true, agg)
		if raw, n := puReconcileAndStripInvalidSlots(agg, 2, s, carrier); raw != 0 || n != 0 || agg[2] == nil ||
			agg[2].Rx != puGiB || agg[2].Tx != mib || d.Cell[key] != [2]uint64{puGiB, mib} {
			t.Errorf("empty subscription %d blocked unambiguous assignment", slot)
		}
	}
}

// 只有录入后的 32 MiB 可以进入两个时点间的增量；当天正式归属、
// 下一次重新读取日账与切换统计区间均不得让录入前的未知用量重新出现。
func TestUsage630ResolvedToday(t *testing.T) {
	dir, e, _, _ := usageDual630(t)
	e.sim = puSIM{Carrier: puUnknownSIM}
	e.env.readNetDev = func() ([]byte, error) { return []byte("rmnet_data0: 1073741825 1 0 0 0 0 0 0 0 1\n"), nil }
	if r := actionPhoneUsageSetAt(dir, map[string]string{"anchor_sim1_gb": "1.5", "anchor_sim2_gb": "3.5", "use_netstats": "off"}, calNow.Add(-time.Minute)); !r.OK {
		t.Fatal(r)
	}
	cfg := puLoadConfig(dir)
	if cfg.AnchorCut["2"].Unknown != puGiB {
		t.Fatalf("missing unresolved cut: %+v", cfg.AnchorCut)
	}
	e.sim = puSIM{Slot: 2, Carrier: "B"}
	e.env.readNetDev = func() ([]byte, error) { return []byte("rmnet_data0: 1107296257 1 0 0 0 0 0 0 0 1\n"), nil }
	e.tick(calNow)
	e.flush(calNow)
	for _, p := range []string{"today", "cycle", "30d"} {
		rows := e.report(p, calNow)["by_sim"].([]map[string]any)
		if rows[1]["cycle_used"] != uint64(3.5*puGiB+32*mib) || rows[0]["cycle_used"] != uint64(1.5*puGiB) {
			t.Fatalf("%s after resolution: %v", p, rows)
		}
		e = newPuEngine(dir, e.env)
		e.tick(calNow)
	}
}

func TestUsage630BusySampler(t *testing.T) {
	dir, e, _, _ := usageDual630(t)
	started, release := make(chan struct{}), make(chan struct{})
	e.env.readNetDev = func() ([]byte, error) {
		close(started)
		<-release
		return []byte("rmnet_data0: 21 1 0 0 0 0 0 0 0 1\n"), nil
	}
	done := make(chan struct{})
	go func() { defer close(done); e.sampleAndFlush() }()
	<-started
	defer func() { close(release); <-done }()
	if r := actionPhoneUsageSetAt(dir, map[string]string{"anchor_sim1_gb": "2"}, time.Now()); r.OK || r.Error != "usage_busy" {
		t.Fatalf("accepted a stale sampling window: %+v", r)
	}
	if _, err := os.Stat(puConfigPath(dir)); !os.IsNotExist(err) {
		t.Fatalf("config changed: %v", err)
	}
}

func TestUsage630QuotaReachedAlert(t *testing.T) {
	for _, tc := range []struct {
		used uint64
		text string
	}{
		{5 * puGiB, "已达套餐上限"},
		{5*puGiB + 1, "已超出套餐上限"},
	} {
		t.Run(tc.text, func(t *testing.T) {
			dir, e, _, events := usageDual630(t)
			if r := actionPhoneUsageSetAt(dir, map[string]string{"plan_sim2_gb": "5", "use_netstats": "off"}, calNow.Add(-time.Minute)); !r.OK {
				t.Fatal(r)
			}
			e.env.readNetDev = func() ([]byte, error) { return fakeNetDev(map[string][2]uint64{"rmnet_data0": {tc.used + 1, 0}}), nil }
			e.tick(calNow)
			if e.checkAlerts(calNow) != 1 || len(*events) != 1 {
				t.Fatalf("alerts %+v", *events)
			}
			a := (*events)[0]
			if a.Extra["level"] != "over" || a.Extra["used_bytes"] != tc.used || !strings.Contains(a.Detail, tc.text) {
				t.Errorf("expected %s for %d bytes, got %+v", tc.text, tc.used, a)
			}
			if e.checkAlerts(calNow.Add(time.Minute)) != 0 || len(*events) != 1 {
				t.Fatal("duplicate limit alert")
			}
		})
	}
}
