package main

import (
	"encoding/json"
	"testing"
	"time"
)

func TestPhoneChartKeepsLocalAndHotspot(t *testing.T) {
	const mi = 1 << 20
	now := time.Date(2026, 12, 17, 13, 30, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, up                                  string
		cell, wifi, hotspot, localCell, localWifi uint64
	}{
		{"蜂窝上游", "rmnet_data0", 80, 120, 40, 40, 120},
		{"无线网卡上游", "wlan0", 80, 120, 40, 80, 80},
		{"仅热点", "rmnet_data0", 0, 0, 72, 0, 0},
		{"热点超过上游", "rmnet_data0", 16, 0, 72, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := clockTestDir(t)
			f := &puFake{boot: "A", route: tc.up, ctr: map[string][2]uint64{"rmnet_data0": {9, 9}, "wlan0": {9, 9}, "wlan2": {9, 9}}, sim: puSIM{Slot: 1, Carrier: "C", SubID: 1}}
			e := newPuEngine(dir, f.env())
			e.tick(now.Add(-time.Minute))
			f.ctr["rmnet_data0"] = [2]uint64{9 + tc.cell*mi, 9}
			f.ctr["wlan0"] = [2]uint64{9 + tc.wifi*mi, 9}
			f.ctr["wlan2"] = [2]uint64{9, 9 + tc.hotspot*mi}
			e.tick(now)
			e.flush(now)
			type row struct {
				Local, Hotspot uint64
				Cell           *uint64 `json:"local_cell"`
				Wifi           *uint64 `json:"local_wifi"`
			}
			read := func(period string) row {
				t.Helper()
				b, err := json.Marshal(e.report(period, now))
				var got struct {
					Hours []row `json:"by_hour"`
					Days  []row `json:"by_day"`
				}
				if err != nil || json.Unmarshal(b, &got) != nil || len(got.Days) == 0 || period == "today" && len(got.Hours) != 24 {
					t.Fatal(err, string(b))
				}
				if period == "today" {
					return got.Hours[now.Hour()]
				}
				return got.Days[len(got.Days)-1]
			}
			for _, period := range []string{"today", "cycle"} {
				r := read(period)
				if r.Local != (tc.localCell+tc.localWifi)*mi || r.Hotspot != tc.hotspot*mi || r.Cell == nil || r.Wifi == nil || *r.Cell != tc.localCell*mi || *r.Wifi != tc.localWifi*mi {
					b, _ := json.Marshal(r)
					t.Errorf("%s %s", period, b)
				}
			}
			// 旧小时只有本机合计，之后采集的新分量无法覆盖整小时，仍需退回合计。
			e.mu.Lock()
			e.day.Hours["13"].Local[0] += mi
			e.mu.Unlock()
			r := read("today")
			if r.Local != (1+tc.localCell+tc.localWifi)*mi || r.Cell != nil || r.Wifi != nil || r.Hotspot != tc.hotspot*mi {
				t.Fatal(r)
			}
		})
	}
}

// 查询窗口与账期可能重叠。按卡图只在本账期内沿用整期证据，套餐始终看整期。
func TestPhoneChartCycleEvidence(t *testing.T) {
	dir, e, c, _ := usageDual630(t)
	if r := actionPhoneUsageSetAt(dir, map[string]string{"billing_day": "26", "use_netstats": "auto"}, calNow); !r.OK {
		t.Fatal(r)
	}
	start := puCycleStart(calNow, 26).Unix()
	c.last = &calResult{CycleStart: start, WindowStart: start, CheckedAt: calNow.Unix(), WindowFull: true, NetstatsOK: true,
		NetstatsCellBySim: []calCellSim{{Slot: 2, Total: 96 * mib}}}
	for date, bytes := range map[string]uint64{"20260925": 16 * mib, "20260927": 32 * mib, "20260930": 64 * mib} {
		d := newPuDay(date)
		d.Cell["0|"+puUnknownSIM] = [2]uint64{bytes, 0}
		if err := puSaveDay(dir, d); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		period            string
		assigned, pending uint64
	}{
		{"today", 64, 0}, {"cycle", 96, 0}, {"month", 0, 112}, {"7d", 0, 112}, {"30d", 0, 112},
	} {
		r := e.report(tc.period, calNow)
		rows := r["by_sim"].([]map[string]any)
		if len(rows) != 2 || rows[0]["slot"] != 1 || rows[1]["slot"] != 2 ||
			rows[1]["total"] != tc.assigned*mib || rows[1]["cycle_used"] != uint64(96*mib) ||
			r["unattributed_cell_bytes"] != tc.pending*mib || r["unattributed_cycle_bytes"] != uint64(0) {
			t.Errorf("%s 卡槽 %+v，未归属 %v，本期未归属 %v", tc.period, rows, r["unattributed_cell_bytes"], r["unattributed_cycle_bytes"])
		}
	}
}

func TestPhoneChartPreviewHours(t *testing.T) {
	dir, f := clockTestDir(t), ledgerPhone()
	f.ctr["wlan2"] = [2]uint64{1, 1}
	e := newPuEngine(dir, f.env())
	e.tick(calNow.Add(-time.Minute))
	f.ctr[f.route], f.ctr["wlan2"] = [2]uint64{40, 17}, [2]uint64{3, 6}
	e.tick(calNow)
	// 同时覆盖原本为空的小时和已经产生真实流量的小时。重复查询不会累加。
	e.env.simHotspot = func(time.Time) ([24][2]uint64, bool) {
		return [24][2]uint64{9: {2, 1}, 12: {4, 2}}, true
	}
	for range 2 {
		r := e.report("today", calNow)
		h := r["by_hour"].([]map[string]any)
		via := r["hotspot_via"].(map[string]puRxTx)["cell"]
		if h[9]["cell"] != uint64(3) || h[9]["hotspot"] != uint64(3) || h[12]["cell"] != uint64(46) ||
			h[12]["hotspot"] != uint64(13) || h[12]["local"] != uint64(33) || via != (puRxTx{Rx: 11, Tx: 5, Total: 16}) {
			t.Fatalf("预览分时 %+v %+v，上游 %+v", h[9], h[12], via)
		}
	}
	e.flush(calNow)
	d, ok := puLoadDay(dir, calNow.Format("20060102"))
	if !ok || d.Hours["9"] != nil || d.Hotspot != ([2]uint64{5, 2}) || d.Hours["12"].Cell != ([2]uint64{30, 10}) {
		t.Fatalf("预览修改了真实日账 %+v", d)
	}
}
