//go:build linux || android

package main

import (
	"math"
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
