//go:build linux || android

package main

import (
	"testing"
)

func TestSpecialReadbackIndependentClassProof(t *testing.T) {
	dir := mockOwnedHTBLinks(t, 9)
	for _, test := range []struct {
		name  string
		alter func(*tcBatchFixture)
	}{
		{"valid", nil},
		{"wrong-flow", func(f *tcBatchFixture) { f.filters[0].classID = 0x19999 }},
		{"wrong-mask", func(f *tcBatchFixture) { f.filters[1].markMask = 0xff000000 }},
		{"action", func(f *tcBatchFixture) { f.filters[1].hasActions = true }},
		{"missing-fw", func(f *tcBatchFixture) { f.filters = nil }},
		{"another-filter", func(f *tcBatchFixture) {
			f.filters = append(f.filters, tcIngressFilter{kind: "u32", priority: 9, classID: 0x19990})
		}},
		{"own-child", func(f *tcBatchFixture) { f.classes["1:5"] = HTBClassStat{HandleRaw: 0x10005, ParentRaw: 0x19990} }},
		{"unknown-handle", func(f *tcBatchFixture) { f.leaves[0].handle = 0x77880000 }},
		{"orphan-filter", func(f *tcBatchFixture) { delete(f.classes, "1:9990"); f.leaves = nil }},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := leashReadbackFixture(rtnlEthPIP, "fq_codel", 125000)
			if test.alter != nil {
				test.alter(&f)
			}
			cs := mockHTBRootClasses()
			for name, c := range f.classes {
				cs[name] = c
			}
			spec := v6SpecialClassSpec{classID: 0x19990, leafHandle: 0x99900000, mark: 0x3000000, mask: 0x3000000, prio4: 6, prio6: 7}
			got, err := inspectV6SpecialTree(dir, "wlan9", 9, spec, append(mockHTBRootQdiscs(9), f.leaves...), cs, f.filters)
			if test.alter != nil && err == nil {
				t.Fatalf("conflicting class accepted: %+v", got)
			}
			if test.alter == nil && (err != nil || !got.target.ipv4 || !got.target.ipv6 || got.target.class.CeilBps != 125000 || got.root.RateBps != 1250000 || got.def.CeilBps != 625000) {
				t.Fatalf("class mismatch: %+v %v", got, err)
			}
		})
	}
}

func TestSpecialReadbackLegacyExpressRequiresProof(t *testing.T) {
	dir := mockOwnedHTBLinks(t, 9)
	cs := mockHTBRootClasses()
	cs["1:10"] = HTBClassStat{ClassID: "1:10", HandleRaw: 0x10010, ParentRaw: rtnlHtbRootCls, RateBps: 1250000, CeilBps: 1250000}
	qs := append(mockHTBRootQdiscs(9), rtnlQdiscBrief{ifIndex: 9, parent: 0x10010, handle: 0x10100000, kind: "fq_codel"})
	spec := v6SpecialClassSpec{classID: 0x18010, leafHandle: 0x80100000, mark: 0x1000000, mask: 0x3000000, prio4: 4, prio6: 5}
	exact := tcIngressFilter{kind: "fw", protocol: rtnlEthPAll, priority: 2, handle: spec.mark, markMask: spec.mask, classID: 0x10010}
	dev := tcIngressFilter{kind: "fw", protocol: rtnlEthPAll, priority: 1, handle: 0x8a0000, markMask: 0xff0000, classID: 0x10010}
	read := func(fs ...tcIngressFilter) (v6SpecialState, error) {
		return inspectV6SpecialTree(dir, "wlan9", 9, spec, qs, cs, fs)
	}
	if got, err := read(dev); err != nil || !got.legacy.absent() {
		t.Fatalf("legitimate MID 10: %+v %v", got, err)
	}
	if _, err := read(dev, exact); err == nil {
		t.Fatal("legacy FW accepted on active MID 10")
	}
	spec.legacyClassID, spec.legacyLeaf = 0x10010, 0x10100000
	if _, err := read(dev); err == nil {
		t.Fatal("device signature mistaken for Express")
	}
	lan := tcIngressFilter{kind: "u32", priority: 2, protocol: rtnlEthPIP, classID: 0x1fffe}
	if got, err := read(lan, exact); err != nil || got.legacy.absent() || !got.legacy.all {
		t.Fatalf("valid legacy: %+v %v", got, err)
	}
}
