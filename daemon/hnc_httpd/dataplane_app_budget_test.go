//go:build linux || android

package main

import (
	"math"
	"path/filepath"
	"testing"
)

func TestAppGroupBudget650(t *testing.T) {
	for _, qos := range []bool{false, true} {
		p := HTBClassStat{ParentRaw: rtnlHtbRootCls, HandleRaw: 0x10005, RateBps: 1_250_000, CeilBps: 1_250_000}
		var group []HTBClassStat
		add := func(h uint32, rate, ceil uint64) {
			group = append(group, HTBClassStat{ParentRaw: p.HandleRaw, HandleRaw: h, RateBps: rate, CeilBps: ceil, Quantum: 30000, CBuffer: 987, Prio: 2})
		}
		add(0x19001, 1_000_000, 1_000_000)
		add(0x19002, 1_000_000, 1_000_000)
		if qos {
			add(0x1a015, 625_000, p.CeilBps)
			add(0x1a016, 437_500, p.CeilBps)
			add(0x1a017, 187_500, p.CeilBps)
		} else {
			add(0x19e05, 125_000, p.CeilBps)
		}
		for _, limited := range []bool{false, true, false} {
			p.RateBps = p.CeilBps
			if limited {
				p.RateBps = htbSharedRate
			}
			changes, err := appGroupChanges(5, 5, p, group, limited, 15.625)
			if err != nil || len(changes) == 0 {
				t.Fatalf("qos %v limited %v: %+v %v", qos, limited, changes, err)
			}
			for _, x := range changes {
				if x.after.CeilBps != x.before.CeilBps || x.after.CBuffer != x.before.CBuffer || x.after.Quantum != x.before.Quantum || x.after.Prio != x.before.Prio || x.after.Buffer == 0 || x.after.Buffer == math.MaxUint32 {
					t.Fatalf("unexpected budget change: %+v", x)
				}
				for i, c := range group {
					if c == x.before {
						group[i] = x.after
					}
				}
			}
			var total uint64
			for _, c := range group {
				total += c.RateBps
			}
			if total > p.CeilBps || limited && total != htbSharedRate+2*appSlotReserve || !limited && total != p.CeilBps {
				t.Fatalf("qos %v limited %v: total=%d", qos, limited, total)
			}
			if changes, err := appGroupChanges(5, 5, p, group, limited, 15.625); err != nil || len(changes) != 0 {
				t.Fatalf("non-idempotent: %+v %v", changes, err)
			}
		}
	}
}

func TestAppBudgetBoundaries650(t *testing.T) {
	for n := 0; n <= v6AppLimitMaxSlots; n++ {
		ceilings := make([]uint64, n)
		for i := range ceilings {
			ceilings[i] = 1250000
		}
		per, rest, err := appBudget(htbSharedRate, 1_250_000, true, ceilings)
		if err != nil || per != appSlotReserve || rest != htbSharedRate {
			t.Fatalf("n=%d: %d+%d %v", n, per, rest, err)
		}
		// 99 台设备、默认类和两条专用队列。
		if shared := 102*htbSharedRate + uint64(n)*per; shared > 64*125 {
			t.Fatalf("global budget exceeded at n=%d", n)
		}
	}
	if _, _, err := appBudget(125, 125, true, []uint64{125, 125, 125, 125, 125, 125, 125}); err == nil {
		t.Fatal("cannot fit seven applications and a default class in 1 kbit")
	}
	for _, ratio := range []QoSDynamicRatios{ComputeDynamicQoSRatios(0, 0), ComputeDynamicQoSRatios(60, 80)} {
		tiers, err := appTierBudget(htbSharedRate, ratio)
		if err != nil || tiers[0]+tiers[1]+tiers[2] != htbSharedRate || min(tiers[0], tiers[1], tiers[2]) < appTierMinimum {
			t.Fatalf("tiers: %+v %v", tiers, err)
		}
		for _, r := range tiers {
			if tcCalcXmitTime(r, htbSharedBurst, 15.625) == math.MaxUint32 {
				t.Fatalf("unrepresentable %d", r)
			}
		}
	}
}

func TestAppRestoreGuards650(t *testing.T) {
	const parent = 0x10005
	const cap = uint64(625000)
	apps := []V6AppLimitSlotAssignment{{Slot: 1, Mid: 5, ClassMinor: 0x9001, CeilBps: 1000000}}
	batch, err := BuildAppLimitSubtreeNetlinkBatch(5, 5, cap, cap, 0, 0, apps, false, 15.625)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		p, d uint64
		ok   bool
	}{
		{"shared", 64, 64, true},
		{"standalone", cap, cap, true},
		{"stale_parent", cap, 64, false},
		{"stale_default", 64, cap, false},
		{"unknown_default", 64, 100, false},
	} {
		cs := map[string]HTBClassStat{
			"1:5":    {HandleRaw: parent, ParentRaw: rtnlHtbRootCls, RateBps: tc.p, CeilBps: cap},
			"1:9999": {HandleRaw: 0x19999, ParentRaw: rtnlHtbRootCls, RateBps: tc.d, CeilBps: cap},
		}
		got, e := appRestoreBudget(5, 5, parent, cs, batch)
		if (e == nil) != tc.ok {
			t.Fatalf("%s %v", tc.name, e)
		}
		if !tc.ok {
			continue
		}
		if got[0x19001].CeilBps != cap || got[0x19e05].CeilBps != cap {
			t.Fatalf("clipped ceiling lost: %+v", got)
		}
		if tc.p == 64 && (got[0x19001].RateBps != 16 || got[0x19e05].RateBps != 64) {
			t.Fatalf("shared rates %+v", got)
		}
		if tc.p == cap && got[0x19001].RateBps+got[0x19e05].RateBps != cap {
			t.Fatalf("standalone rates %+v", got)
		}
	}
	if _, e := BuildAppLimitSubtreeNetlinkBatch(5, 5, cap, cap, 0, 0, append(apps, apps[0]), false, 15.625); e == nil {
		t.Fatal("duplicate application slot")
	}
	if _, e := BuildAppQoSSubtreeNetlinkBatch(5, 5, 64, cap, 0, 0, QoSDynamicRatios{}, 50); e == nil {
		t.Fatal("unrepresentable low-rate bucket must fail")
	}
	if _, e := BuildAppQoSSubtreeNetlinkBatch(5, 5, 23, cap, 0, 0, QoSDynamicRatios{}, 15.625); e == nil {
		t.Fatal("insufficient tier budget must fail")
	}
	if _, e := appTierShares(500, math.MaxUint64, 0, math.MaxUint64); e == nil {
		t.Fatal("tier weight overflow")
	}
}

func TestAppBudgetUsesPublishedWeightsAcrossShaperSwitch(t *testing.T) {
	dir := mockOwnedHTBLinks(t, 2, 3)
	writeFileT(t, filepath.Join(dir, "run", "hnc_state"), "ACTIVE:wlan2\n")
	q, f := nlBatchDumpQdiscsFn, nlBatchDumpFiltersFn
	t.Cleanup(func() { nlBatchDumpQdiscsFn, nlBatchDumpFiltersFn = q, f })
	nlBatchDumpQdiscsFn = func(_, idx int) ([]rtnlQdiscBrief, error) {
		qs := mockHTBRootQdiscs(idx)
		for i := range 3 {
			qs = append(qs, rtnlQdiscBrief{ifIndex: idx, kind: "fq_codel", parent: 0x1a015 + uint32(i), handle: appQoSLeafMajor(5, i+1)})
		}
		return qs, nil
	}
	nlBatchDumpFiltersFn = func(int, int, uint32) ([]tcIngressFilter, error) {
		return []tcIngressFilter{
			{classID: 0x1a015, kind: "fw", protocol: rtnlEthPAll, priority: 5, handle: v6AppQoSTier1Mark, markMask: DefaultAppQoSMarkMask},
			{classID: 0x1a016, kind: "matchall", protocol: rtnlEthPAll, priority: v6InnerPrioDefAll, handle: 1, matchAny: true},
			{classID: 0x1a017, kind: "fw", protocol: rtnlEthPAll, priority: 5, handle: v6AppQoSTier3Mark, markMask: DefaultAppQoSMarkMask},
		}, nil
	}
	dynamic := [3]uint64{875000, 250000, 125000}
	for _, tc := range []struct {
		name          string
		idx, recorded int
		port          string
		want          [3]uint64
	}{
		{"primary", 2, 3, "wlan3", dynamic},
		{"secondary", 3, 3, "wlan3", dynamic},
		{"replaced", 3, 13, "wlan3", [3]uint64{625000, 437500, 187500}},
		{"renamed", 3, 3, "wlan4", [3]uint64{625000, 437500, 187500}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := V6NativeRestoreReport{DownstreamIfaces: []string{"wlan2", tc.port}, QoSRatios: ComputeDynamicQoSRatios(60, 0)}
			if err := publishAppQoSProfile(dir, report, []int{2, tc.recorded}); err != nil {
				t.Fatal(err)
			}
			cs := mockHTBRootClasses()
			p := HTBClassStat{HandleRaw: 0x10005, ParentRaw: rtnlHtbRootCls, RateBps: 1250000, CeilBps: 1250000}
			ids := [3]string{"1:a015", "1:a016", "1:a017"}
			for i, name := range ids {
				cs[name] = HTBClassStat{HandleRaw: 0x1a015 + uint32(i), ParentRaw: p.HandleRaw, RateBps: dynamic[i], CeilBps: p.CeilBps, Prio: uint32(i)}
			}
			for _, limited := range []bool{true, false} {
				p, _ = htbBudgetClass(p, limited, 15.625)
				cs["1:5"] = p
				changes, err := planHTBAppBudget(dir, -1, tc.idx, cs, limited, 15.625)
				if err != nil {
					t.Fatal(err)
				}
				for _, x := range changes {
					cs[formatTCHandle(x.after.HandleRaw)] = x.after
				}
				want := tc.want
				if limited {
					want = [3]uint64{44, 12, 8}
				}
				for i, name := range ids {
					c := cs[name]
					if c.RateBps != want[i] || c.CeilBps != 1250000 || c.Prio != uint32(i) {
						t.Errorf("%s shared=%t rate=%d want=%d ceil=%d prio=%d", name, limited, c.RateBps, want[i], c.CeilBps, c.Prio)
					}
				}
				if edits, err := planHTBAppBudget(dir, -1, tc.idx, cs, limited, 15.625); err != nil || len(edits) != 0 {
					t.Fatalf("下一轮不应再修正 %v %v", edits, err)
				}
			}
		})
	}
}
