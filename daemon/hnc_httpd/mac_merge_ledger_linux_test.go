//go:build linux

package main

import (
	"encoding/json"
	"strconv"
	"testing"
	"time"
)

// 两端有各自的上下行累计。改结算日后又产生目标流量，拆分只能撤销旧设备转入的部分。
func TestMergeLedgerBillingChange(t *testing.T) {
	for _, tc := range []struct {
		name              string
		day               int
		rollover, partial bool
	}{
		{"原结算日", 15, false, false},
		{"窗口提前", 1, false, false},
		{"窗口推后", 20, false, false},
		{"两端有新旧分段", 20, false, true},
		{"自然跨月", 15, true, false},
		{"自然跨月再提前", 1, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			anchor := time.Now().UTC().AddDate(0, 0, -25)
			at := time.Date(anchor.Year(), anchor.Month(), 25, 12, 0, 0, 0, time.UTC)
			if tc.partial {
				at = at.AddDate(0, 0, -8)
			}
			r := quotaLabStart(t, at)
			setDay := func(day int) {
				t.Helper()
				if v := actionPhoneUsageSetAt(r.dir, map[string]string{"billing_day": strconv.Itoa(day)}, r.now); !v.OK {
					t.Fatal(v)
				}
			}
			setDay(15)
			r.quota(identityA, "monthly_gb", "1")
			sample := func(srcRx, srcTx, rx, tx int) {
				t.Helper()
				row := func(ip string, rx, tx int) map[string]any {
					return map[string]any{"online": true, "last_seen": r.now.Unix(), "ip": ip, "rx_bytes": rx, "tx_bytes": tx, "stats_families": [4]int{rx, tx}}
				}
				devices := map[string]any{identityB: row("192.168.43.11", rx, tx)}
				if srcRx >= 0 {
					devices[identityA] = row("192.168.43.10", srcRx, srcTx)
				}
				data, err := json.Marshal(devices)
				if err != nil {
					t.Fatal(err)
				}
				r.snapshot(data, true)
			}
			s := &server{hncDir: r.dir, limitCtl: r.c, jsonCache: newJSONFileCache()}
			check := func(stage string, day int, wantA, wantB rxTxPair) {
				t.Helper()
				snapshot := s.usageMonthSnapshot(t.Context(), r.now, billingPeriodStart(r.now, day), day)
				devices, _ := snapshot["devices"].(map[string]rxTxPair)
				if snapshot["available"] != true || devices[identityA] != wantA || devices[identityB] != wantB {
					t.Errorf("%s 源=%v 目标=%v，期望源=%v 目标=%v", stage, devices[identityA], devices[identityB], wantA, wantB)
				}
			}
			sample(0, 0, 0, 0)
			if tc.partial {
				sample(60, 10, 30, 10)
				r.jump(8 * 24 * time.Hour)
				sample(60, 10, 30, 10)
			}
			sample(70, 30, 40, 20)
			check("合并前", 15, rxTxPair{70, 30}, rxTxPair{40, 20})
			mergeAt(t, s, identityA, identityB, r.now)
			check("合并后", 15, rxTxPair{}, rxTxPair{110, 50})
			wantA, wantB := rxTxPair{70, 30}, rxTxPair{50, 40}
			if tc.partial {
				wantA, wantB = rxTxPair{10, 20}, rxTxPair{20, 30}
			}
			if tc.rollover {
				r.jump(time.Date(anchor.Year(), anchor.Month()+1, 15, 12, 0, 0, 0, time.UTC).Sub(r.now))
				sample(-1, 0, 40, 20)
				wantA, wantB = rxTxPair{}, rxTxPair{10, 20}
			}
			setDay(tc.day)
			sample(-1, 0, 50, 40)
			check("新结算日", tc.day, rxTxPair{}, rxTxPair{wantA.RX + wantB.RX, wantA.TX + wantB.TX})
			r.checkpoint()
			r.newCtl()
			s.limitCtl = r.c
			s.actionMu.Lock()
			res, err := s.deviceUnmerge(identityA, identityB, false, r.now)
			s.actionMu.Unlock()
			if err != nil || len(res.Warnings) > 0 || res.LegacyFallback {
				t.Fatalf("拆分失败 %v %v", res, err)
			}
			check("拆分后", tc.day, wantA, wantB)
			r.newCtl()
			s.limitCtl = r.c
			sample(-1, 0, 50, 40)
			check("重启取样", tc.day, wantA, wantB)
		})
	}
}

// 旧地址在拆分前已重新出现。旧快照恢复策略，已结算的新会话仍归旧地址。
func TestMergeLedgerSourceReturn(t *testing.T) {
	for _, seen := range []bool{false, true} {
		t.Run(map[bool]string{true: "有旧账", false: "原本无账"}[seen], func(t *testing.T) {
			now := time.Now().UTC()
			r := quotaLabStart(t, time.Date(now.Year(), now.Month(), now.Day(), 12, 0, 0, 0, time.UTC))
			before := rxTxPair{}
			if seen {
				r.sample(0, 0)
				r.sample(70, 30)
				before = rxTxPair{70, 30}
			}
			s := &server{hncDir: r.dir, limitCtl: r.c, jsonCache: newJSONFileCache()}
			mergeAt(t, s, tMAC, identityB, r.now)
			sample := func(rx, tx int) {
				snapshot, err := json.Marshal(map[string]any{tMAC: map[string]any{
					"ip": "192.168.43.12", "last_seen": r.now.Unix(), "online": true, "rx_bytes": rx, "tx_bytes": tx, "stats_families": [4]int{rx, tx},
				}})
				if err != nil {
					t.Fatal(err)
				}
				r.snapshot(snapshot, true)
			}
			sample(700, 300)
			sample(705, 308)
			if got, _ := r.month(1); got != (rxTxPair{5, 8}) {
				t.Fatalf("新会话未计入初始差分 %v", got)
			}
			s.actionMu.Lock()
			res, err := s.deviceUnmerge(tMAC, identityB, false, r.now)
			s.actionMu.Unlock()
			if err != nil || len(res.Warnings) > 0 || res.LegacyFallback {
				t.Fatal(res, err)
			}
			r.newCtl()
			if got, _ := r.month(1); got != (rxTxPair{before.RX + 5, before.TX + 8}) {
				t.Errorf("拆分后新会话被覆盖 %v", got)
			}
			sample(708, 310)
			if got, _ := r.month(1); got != (rxTxPair{before.RX + 8, before.TX + 10}) {
				t.Errorf("拆分后新增量或基线丢失 %v", got)
			}
		})
	}
}

// 多来源在同一天留下不同起点。链式转入的凭据也要能在重启后核对、撤销。
func TestMergeLedgerChainedSegments(t *testing.T) {
	start := time.Date(2026, 10, 1, 0, 0, 0, 0, time.Local)
	owner := func(offset int) *ctlDevState {
		u := usageAcc{DayKey: "2026-10-25", MonthKey: "2026-10-01", MonthWindow: counterWindow{First: start.Unix()}, Evidence: &monthEvidence{}}
		for n := 0; n < 24; n++ {
			u.Evidence.Segments = append(u.Evidence.Segments, counterSegment{First: start.AddDate(0, 0, n).Unix() + int64(offset), RX: 1, TX: 2})
			u.MonthBytes += 3
			u.MonthRx++
			u.MonthTx += 2
		}
		return &ctlDevState{Usage: u}
	}
	a, b, c := owner(1), owner(2), owner(3)
	mergeCtlUsageWithTransfer(b, a)
	arch := macMergeArchive{MergedAt: start.AddDate(0, 0, 24).Unix(), ToBefore: macDeviceSnap{CtlState: cloneCtlDevState(c)}}
	arch.UsageTransferred = mergeCtlUsageWithTransfer(c, b)
	encoded, err := json.Marshal(ctlStateFile{Version: 1, Devices: map[string]*ctlDevState{identityC: c}})
	if err != nil {
		t.Fatal(err)
	}
	state, err := decodePolicyState(encoded)
	if err != nil {
		t.Fatal(err)
	}
	target := state.Devices[identityC]
	key := newUsageMonthKey(start.AddDate(0, 0, 19), 20)
	target.Usage.repriceMonth(key, 1)
	if total, pair, _ := target.Usage.monthAt(key.start); total != 45 || pair != (rxTxPair{15, 30}) {
		t.Fatalf("链式合并少计 %v %v", total, pair)
	}
	revertCtlUsageTransfer(target, arch.UsageTransferred, &arch)
	if total, pair, _ := target.Usage.monthAt(key.start); total != 15 || pair != (rxTxPair{5, 10}) {
		t.Fatalf("撤销合并后仍有来源分段 %v %v", total, pair)
	}
}
