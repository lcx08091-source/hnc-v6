//go:build linux || android

package main

import (
	"strings"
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

func TestSpecialReadbackFromTC(t *testing.T) {
	dir := mockOwnedHTBLinks(t, 9)
	spec := v6SpecialClassSpec{classID: 0x19990, leafHandle: 0x99900000, mark: 0x3000000, mask: 0x3000000, prio4: 6, prio6: 7}
	const dump = "qdisc htb 1: root refcnt 3 r2q 10 default 0x9999 direct_packets_stat 0 direct_qlen 1000\n" +
		"qdisc fq_codel 9990: parent 1:9990 limit 10240p flows 1024 quantum 1514 target 5ms interval 100ms\n" +
		"qdisc clsact ffff: parent ffff:fff1\n" +
		"class htb 1:9999 parent 1:1 leaf 9999: prio 7 rate 450Mbit ceil 450Mbit burst 1602b cburst 1602b\n" +
		"class htb 1:1 root rate 1Gbit ceil 1Gbit burst 1600b cburst 1600b\n" +
		"class fq_codel 77aa:387 parent 77aa:\n" +
		"class htb 1:9990 parent 1:1 leaf 9990: prio 7 rate 1500Kbit ceil 1500Kbit burst 8Kb cburst 8Kb\n" +
		"filter protocol ip pref 6 fw chain 0\n" +
		"filter protocol ip pref 6 fw chain 0 handle 0x3000000/0x3000000 classid 1:9990\n" +
		"filter protocol ipv6 pref 7 fw chain 0\n" +
		"filter protocol ipv6 pref 7 fw chain 0 handle 0x3000000/0x3000000 classid 1:9990\n"
	st, err := parseV6SpecialText(dir, "wlan9", 9, spec, dump)
	if err != nil || st.root.RateBps != 125000000 || st.def.CeilBps != 56250000 || st.target.class.CeilBps != 187500 || st.target.class.Prio != 7 || st.target.all || !st.target.ipv4 || !st.target.ipv6 {
		t.Fatalf("readback %+v err=%v", st, err)
	}
	for _, bad := range []string{
		strings.Replace(dump, "classid 1:9990", "classid 1:9999", 1),
		strings.Replace(dump, "parent 1:9990", "parent 1:9999", 1),
		strings.Replace(dump, "0x3000000/0x3000000", "0x3000000", 1),
		strings.Replace(dump, "1500Kbit", "1500x", 1),
		strings.Replace(dump, "fq_codel 9990:", "fq_codel 1234:", 1),
		dump + " action order 1: mirred (Egress Redirect to device ifb0) stolen\n",
		dump + "filter protocol ipv6 pref 7 fw chain 0\n",
		dump + "class htb 1:abcd parent 1:9990 prio 1 rate 1Mbit ceil 1Mbit\n",
	} {
		if _, err := parseV6SpecialText(dir, "wlan9", 9, spec, bad); err == nil {
			t.Fatalf("accepted unsafe snapshot %s", bad)
		}
	}
}

func TestSpecialReadbackOldMasksAreDirectional(t *testing.T) {
	dir := mockOwnedHTBLinks(t, 9)
	for _, spec := range []v6SpecialClassSpec{
		{classID: 0x19990, leafHandle: 0x99900000, mark: 0x3000000, mask: v6SpecialFilterMask, prio4: 6, prio6: 7},
		{classID: 0x18010, leafHandle: 0x80100000, mark: 0x1000000, mask: v6SpecialFilterMask, prio4: 4, prio6: 5},
	} {
		cs := mockHTBRootClasses()
		name := formatTCHandle(spec.classID)
		cs[name] = HTBClassStat{ClassID: name, HandleRaw: spec.classID, ParentRaw: 0x10001, RateBps: 125000, CeilBps: 125000}
		qs := append(mockHTBRootQdiscs(9), rtnlQdiscBrief{ifIndex: 9, parent: spec.classID, handle: spec.leafHandle, kind: "fq_codel"})
		for _, pair := range [][2]uint32{{0x3000000, 0x3800000}, {0x3800000, 0x3000000}, {0x3800000, 0x3800000}, {0x3000000, 0x3000000}, {0x3ff0000, 0x3800000}} {
			fs := []tcIngressFilter{{priority: spec.prio4, kind: "fw", protocol: rtnlEthPIP, handle: spec.mark, markMask: pair[0], classID: spec.classID},
				{priority: spec.prio6, kind: "fw", protocol: rtnlEthPIPv6, handle: spec.mark, markMask: pair[1], classID: spec.classID}}
			st, e := inspectV6SpecialTree(dir, "wlan9", 9, spec, qs, cs, fs)
			if pair[0] == 0x3ff0000 {
				if e == nil {
					t.Fatal("unrecognized mask accepted")
				}
				continue
			}
			if e != nil || st.target.oldAll || st.target.oldIPv4 != (pair[0] == 0x3000000) || st.target.oldIPv6 != (pair[1] == 0x3000000) || st.target.oldMask() != (pair[0] != spec.mask || pair[1] != spec.mask) {
				t.Fatalf("%s: masks=%x target=%+v err=%v", name, pair, st.target, e)
			}
		}
	}
}
