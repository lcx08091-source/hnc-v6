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
