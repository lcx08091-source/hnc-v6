//go:build linux || android

package main

import (
	"encoding/binary"
	"net"
	"testing"
)

func TestDeviceRootSnapshot(t *testing.T) {
	const macID = 1
	const target = 0x10100
	const v4 = "192.168.43.7"
	const v6 = "2001:db8::7"
	mark, mask := readDeviceMarkSpec("", macID)
	v4msg, err := buildU32IPv4FilterMsg(7, 12, 0x10000, 101, net.ParseIP(v4), false, target)
	if err != nil {
		t.Fatal(err)
	}
	v6msg, err := BuildU32IPv6FilterMsg(7, 12, 0x10000, 201, net.ParseIP(v6), true, target)
	if err != nil {
		t.Fatal(err)
	}
	data := buildFwFilterMsg(7, 12, 0x10000, 1, 3, mark, mask, target)
	data = append(data, v4msg...)
	data = append(data, v6msg...)
	for _, parent := range []uint32{0xfffffff2, target} {
		data = append(data, buildFwFilterMsg(7, 12, parent, 1, 3, mark, mask, target)...)
	}
	chain := buildFwFilterMsg(7, 12, 0x10000, 1, 3, mark, mask, target)
	chain = rtnlPutAttrU32(chain, 11, 10)
	binary.LittleEndian.PutUint32(chain, uint32(len(chain)))
	data = append(data, chain...)
	var raw []tcIngressFilter
	if _, err := parseTCFilterChunk(data, 7, 12, rtnlHtbRootMaj, &raw); err != nil {
		t.Fatal(err)
	}
	got := deviceRootFilters(raw)
	if len(got) != 3 {
		t.Fatalf("parent/chain leaked: %+v", got)
	}
	for i, f := range got {
		if !f.MatchesDevice(macID, v4, []string{v6}, i == 2) || f.MatchesDevice(2, v4, []string{v6}, i == 2) {
			t.Fatalf("wrong device: %+v", f)
		}
		if i != 0 && (f.MatchesDevice(macID, v4, []string{v6}, i != 2) || f.MatchesDevice(macID, "192.168.43.8", nil, i == 2)) {
			t.Fatalf("wrong IP or direction: %+v", f)
		}
		for _, mutate := range []func(*deviceRootFilter){
			func(p *deviceRootFilter) { p.Priority = 88 },
			func(p *deviceRootFilter) { p.ClassID++ },
			func(p *deviceRootFilter) { p.HasActions = true },
			func(p *deviceRootFilter) { p.Protocol = 0x806 },
			func(p *deviceRootFilter) { p.Hash = true },
		} {
			cloned := f
			mutate(&cloned)
			if cloned.MatchesDevice(macID, v4, []string{v6}, i == 2) {
				t.Fatalf("foreign signature accepted: %+v", cloned)
			}
		}
	}
	for _, p := range []uint16{1, 50} {
		f := got[0]
		f.Priority = p
		if !f.MatchesDevice(macID, "", nil, false) {
			t.Fatalf("missing fw classification %+v", f)
		}
		f.Mask |= 1
		if f.MatchesDevice(macID, "", nil, false) {
			t.Fatalf("netd mask accepted %+v", f)
		}
	}
}

func TestDeviceLeafSwitchUsesFreeHandle(t *testing.T) {
	const cls = 0x10100 // mark_id=1
	for _, tt := range []struct {
		old, mate  uint32
		kind, mode string
		up         bool
		want       uint32
		fail       bool
	}{
		{0x1100, 0, "fq_codel", "off", false, 0x3100, false},
		{0x3100, 0, "pfifo", "auto", false, 0x1100, false},
		{0x2100, 0, "pfifo", "auto", true, 0x4100, false},
		{0x4100, 0, "fq", "off", true, 0x2100, false},
		{0x1100, 0x3100, "fq_codel", "off", false, 0, true},
		{0x1100, 0, "netem", "off", false, 0, false},
		{0x1100, 0, "cake", "auto", false, 0, false},
		{0x1100, 0, "other", "auto", false, 0, true},
	} {
		got, err := deviceLeafTarget([]rtnlQdiscBrief{{handle: tt.old << 16, parent: cls, kind: tt.kind}, {handle: tt.mate << 16, parent: 0x10007, kind: "sfq"}}, cls, tt.up, tt.mode)
		if (err != nil) != tt.fail || got != tt.want<<16 {
			t.Fatalf("%+v got=%x err=%v", tt, got, err)
		}
	}
}

func TestDeviceFilterConflictIsNotOwnership(t *testing.T) {
	mark, mask := readDeviceMarkSpec("", 5)
	target := rootDeviceTarget{mid: 5, mark: mark, mask: mask, classID: 0x10005}
	base := deviceRootFilter{Kind: "fw", Priority: 1, Protocol: 3, ClassID: target.classID, Handle: mark, Mask: mask}
	u32 := deviceRootFilter{Kind: "u32", Priority: 105, Protocol: 0x800, ClassID: target.classID, Handle: 0x80000800, Destination: "192.168.43.5"}
	foreign := deviceRootFilter{Kind: "fw", Priority: 1, Protocol: 3, ClassID: 0x10006, Handle: mark + 0x10000, Mask: mask}
	if err := target.inspectFilters([]deviceRootFilter{base, u32, foreign}); err != nil || len(target.current) != 2 {
		t.Fatalf("%+v %v", target.current, err)
	}
	for _, other := range []deviceRootFilter{
		{Kind: "bpf", Priority: 105, Protocol: 0x800, Handle: 777},
		{Kind: "fw", Priority: 1, Protocol: 3, ClassID: 0x10009, Handle: mark, Mask: mask},
		{Kind: "u32", Priority: 105, Protocol: 0x800, ClassID: target.classID, Handle: 0x80000800, Source: "192.168.43.5"},
		{Kind: "fw", Priority: 1, Protocol: 3, ClassID: target.classID, Handle: mark, Mask: mask, HasActions: true},
		{Kind: "fw", Priority: 1, Protocol: 3, ClassID: target.classID, Handle: mark, Mask: mask ^ 0x00010000},
	} {
		if err := target.inspectFilters([]deviceRootFilter{base, u32, other}); err == nil {
			t.Fatalf("not rejected: %+v", other)
		}
	}
}

func TestDeviceLeafRejectsOtherOwnerEvenWhenKindMatches(t *testing.T) {
	const parent = 0x10005
	for _, bad := range []rtnlQdiscBrief{
		{parent: parent, handle: 0x55550000, kind: "fq_codel"},
		{parent: parent, handle: 0x20050000, kind: "netem"},
		{parent: parent, handle: 0x55550000, kind: "cake"},
		{parent: parent, handle: 0x10050001, kind: "pfifo"},
		{parent: parent, kind: "netem"},
		{parent: parent, kind: "unknown"},
	} {
		if got, err := deviceLeafTarget([]rtnlQdiscBrief{bad}, parent, false, "auto"); err == nil {
			t.Errorf("accepted foreign leaf %+v, handle %08x", bad, got)
		}
		if staleLeafOwned(staleHTBEvidence{leaves: map[uint32]rtnlQdiscBrief{parent: bad}}, parent, 5, true, false) {
			t.Errorf("would delete foreign leaf %+v", bad)
		}
	}
	for _, q := range []rtnlQdiscBrief{
		{parent: parent, kind: "pfifo"}, {parent: parent, handle: 0x10050000, kind: "netem"}, {parent: parent, handle: 0x30050000, kind: "cake"},
	} {
		if _, err := deviceLeafTarget([]rtnlQdiscBrief{q}, parent, false, "auto"); err != nil {
			t.Fatalf("owned or default leaf rejected %+v %v", q, err)
		}
		if !staleLeafOwned(staleHTBEvidence{leaves: map[uint32]rtnlQdiscBrief{parent: q}}, parent, 5, true, false) {
			t.Errorf("could not clean owned leaf %+v", q)
		}
	}
}

func TestDeviceLeafRejectsAmbiguousParentAndAlternateCollision(t *testing.T) {
	const parent = 0x10005
	current := rtnlQdiscBrief{parent: parent, handle: 0x10050000, kind: "fq_codel"}
	for _, other := range []rtnlQdiscBrief{
		{parent: parent, handle: 0x30050000, kind: "pfifo"},
		{parent: 0x10008, handle: 0x30050000, kind: "pfifo"},
	} {
		if _, err := deviceLeafTarget([]rtnlQdiscBrief{current, other}, parent, false, "auto"); err == nil {
			t.Fatalf("missed conflict %+v", other)
		}
	}
}
