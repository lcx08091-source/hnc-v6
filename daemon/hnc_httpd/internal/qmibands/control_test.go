// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"bytes"
	"encoding/json/v2"
	"slices"
	"strings"
	"testing"
)

// Model the supplied GT7 Pro read-only summary (not a physical-device SET).
func controlFixture(t *testing.T) ControlSnapshot {
	f := trialFixture(t)
	for i := range f.Profiles {
		p := &f.Profiles[i]
		p.HasLegacy = true
		copy(p.Legacy[:], p.LTE[:8])
	}
	return ControlSnapshot{LTE: f.LTE, NR: f.NR, Profiles: f.Profiles, UIM: [2]int{2, 1},
		LTEKeys: [2]string{"empty", "empty"}, NRKeys: [2]string{"unknown", "unknown"},
		BandsWrite: true, LTEWrite: true, NRWrite: true}
}

func TestControlBandNarrowingAndRecovery(t *testing.T) {
	s := controlFixture(t)
	for i := 1; i <= 2; i++ {
		o, ok := s.Options(i)
		if !ok || len(o.LTE) != 16 || len(o.SA) != 16-4*i || len(o.NSA) != len(o.SA) ||
			!o.BandLTE || !o.BandSA || !o.BandNSA || !o.LTECell || o.NRCell || o.NRState != "unknown" {
			t.Fatalf("bad options %d %+v", i, o)
		}
		for _, f := range []string{"lte", "sa", "nsa"} {
			keep := []int{78}
			if f == "lte" {
				keep = []int{66}
			}
			p, err := s.Plan(i, f, keep, nil)
			if err != nil {
				t.Fatal(err)
			}
			keep[0] = -1
			want := s
			b := &want.Profiles[i-1]
			var mask, orig []byte
			switch f {
			case "lte":
				b.LTE = [32]byte{8: 2, 31: byte(i)}
				b.Legacy = [8]byte{}
				mask, orig = b.LTE[:], s.Profiles[i-1].LTE[:]
			case "sa":
				b.SA = [64]byte{5: 0x80, 9: 0x20, 63: byte(4 + i)}
				mask, orig = b.SA[:], s.Profiles[i-1].SA[:]
			case "nsa":
				b.NSA = [64]byte{9: 0x20, 63: byte(10 + i)}
				mask, orig = b.NSA[:], s.Profiles[i-1].NSA[:]
			}
			if !p.Original(s) || p.Original(want) || p.Applied(s) || !p.Applied(want) || !p.CanRestore(want) || p.CanRestore(s) {
				t.Fatalf("transition mismatch %d %s", i, f)
			}
			for _, op := range []string{"apply", "restore"} {
				id, body, e := (ControlJob{Op: op, Plan: &p}).write()
				if e != nil || id != 0x33 {
					t.Fatal("wrong command")
				}
				tag, got, e := decodeTrialPacket(append([]byte{0, 2, 0, 0x33, 0, byte(len(body)), 0}, body...))
				required := mask
				if op == "restore" {
					required = orig
				}
				if e != nil || tag != map[string]byte{"lte": 0x23, "sa": 0x2c, "nsa": 0x2d}[f] || !bytes.Equal(got, required) {
					t.Fatalf("unexpected %s %s mask", f, op)
				}
			}
			peerChanged := want
			peerChanged.Profiles[2-i].Mode[0] ^= 0x40
			if p.Applied(peerChanged) || !p.CanRestore(peerChanged) {
				t.Fatal("foreign peer change must invalidate success but not own-field recovery")
			}
			moved := want
			moved.UIM = [2]int{1, 2}
			if p.Applied(moved) || p.CanRestore(moved) {
				t.Fatal("wrong subscription after remap")
			}
			if f == "lte" {
				stale := want
				stale.Profiles[i-1].Legacy = s.Profiles[i-1].Legacy
				if p.Applied(stale) || !p.CanRestore(stale) {
					t.Fatal("non-mirroring legacy must fail trial but permit extension restoration")
				}
				stale.Profiles[i-1].LTE[1] ^= 1
				if p.CanRestore(stale) {
					t.Fatal("foreign extension overwritten")
				}
			}
		}
	}
}

func TestControlRoutePreservesMissingSwitchType(t *testing.T) {
	s := controlFixture(t)
	for _, bad := range []DataRoute{{Untyped: true}, {Temporary: true}, {DDS: 1, Temporary: true, Untyped: true}, {DDS: 3}, {DDS: -1}} {
		s.DataRoute = bad
		if s.Valid() {
			t.Fatal("accepted impossible DDS", bad)
		}
	}
	s.DataRoute = DataRoute{DDS: 2, Untyped: true}
	p, err := s.Plan(1, "sa", []int{78}, nil)
	if err != nil {
		t.Fatal(err)
	}
	selected, ok := p.desired()
	if !ok {
		t.Fatal("missing selected snapshot")
	}
	j := ControlJob{Op: "restore", Plan: &p, RestoreRoute: s.DataRoute}
	wire, err := json.Marshal(j)
	if err != nil {
		t.Fatal(err)
	}
	var decoded ControlJob
	if err = json.Unmarshal(wire, &decoded, json.RejectUnknownMembers(true)); err != nil || !decoded.Restorable(selected) || !decoded.Plan.Base.Same(s) {
		t.Fatal("route did not survive worker pipe", err)
	}
	selected.Untyped = false
	if decoded.Restorable(selected) || decoded.Plan.Applied(selected) {
		t.Fatal("changed route evidence was ignored")
	}
}

func TestControlUnsupportedNeverSends(t *testing.T) {
	s := controlFixture(t)
	for _, tc := range []struct {
		client int
		family string
		bands  []int
		cell   *CellInput
	}{
		{2, "sa", []int{20}, nil}, {2, "nsa", []int{78, 78}, nil}, {0, "sa", []int{78}, nil},
		{1, "lte", s.LTE, nil}, {1, "nr_channel", nil, &CellInput{78, 630048, -1, 1}},
		{1, "lte_pci", nil, &CellInput{3, 1220, 0, -1}}, // D7 can also be B66 at 66756
		{1, "lte_pci", nil, &CellInput{66, 66536, 1, -1}},
		{1, "lte_pci", nil, &CellInput{3, 1800, 504, -1}},
		{1, "lte_pci", []int{3}, &CellInput{3, 1800, 0, -1}},
		{1, "lte_channel", nil, &CellInput{3, 1800, -1, -1}},
		{1, "nr_pci", nil, &CellInput{78, 630048, 43, 1}},
	} {
		if _, err := s.Plan(tc.client, tc.family, tc.bands, tc.cell); err == nil {
			t.Fatalf("accepted %s", tc.family)
		}
	}
	p, _ := s.Plan(1, "sa", []int{78}, nil)
	if !p.Valid() {
		t.Fatal("fixture")
	}
	for _, j := range []ControlJob{{Op: "probe", Plan: &p}, {Op: "restore"}, {Op: "apply", Plan: &p, Target: &CellInput{}}, {Op: "clear", Plan: &p}, {Op: "restore", Plan: &ControlPlan{}}} {
		r := control(t.Context(), func() (transport, error) { t.Fatal("invalid job opened transport"); return nil, errMalformed }, j)
		if !r.Valid() || r.Sent || r.Ack || r.State != Invalid {
			t.Fatal("unexpected invalid reply")
		}
	}
	lone := s
	lone.UIM[0] = 0
	lone.LTEKeys[0] = ""
	lone.NRKeys[0] = ""
	lone.Profiles[0] = trialPolicy{}
	if _, ok := lone.Options(1); ok {
		t.Fatal("absent")
	}
	if _, ok := lone.Options(2); !ok {
		t.Fatal("present")
	}
	for _, change := range []func(*ControlSnapshot){
		func(b *ControlSnapshot) { b.Profiles[0].Legacy[0] ^= 1 },
		func(b *ControlSnapshot) { b.NRKeys[0] = "other" },
		func(b *ControlSnapshot) { b.LTEKeys[0] = strings.Repeat("a", 64) },
		func(b *ControlSnapshot) { b.UIM = [2]int{1, 1} },
		func(b *ControlSnapshot) { b.BandsWrite = false },
	} {
		b := s
		change(&b)
		if _, err := b.Plan(1, "lte", []int{3}, nil); err == nil {
			t.Fatal("unsafe selection allowed")
		}
	}
}
func TestControlCellDigestAndIsolation(t *testing.T) {
	s := controlFixture(t)
	s.NRKeys[0] = "empty"
	s.LTEFull = true
	for _, tc := range []struct {
		family string
		input  CellInput
		id     uint16
	}{
		{"lte_pci", CellInput{66, 66536, 0, -1}, 0xd8}, {"nr_channel", CellInput{78, 630048, -1, 1}, 0x10e},
		{"nr_pci", CellInput{78, 630048, 1007, 1}, 0x10e},
	} {
		p, e := s.Plan(1, tc.family, nil, &tc.input)
		if e != nil {
			t.Fatal(tc.family, e)
		}
		id, _, e := (ControlJob{Op: "apply", Plan: &p, Target: &tc.input}).write()
		if e != nil || id != tc.id {
			t.Fatal("wrong message")
		}
		raw, e := json.Marshal(p)
		if e != nil || bytes.Contains(raw, []byte("630048")) || bytes.Contains(raw, []byte("66536")) || bytes.Contains(raw, []byte("Channel")) {
			t.Fatal("cell target in journal")
		}
		var round ControlPlan
		if json.Unmarshal(raw, &round, json.RejectUnknownMembers(true)) != nil || !round.Valid() || !round.Original(s) {
			t.Fatal("restart")
		}
		got := s
		keys := &got.NRKeys
		if tc.id == 0xd8 {
			keys = &got.LTEKeys
		}
		keys[0] = p.Key
		if !round.Applied(got) || !round.CanRestore(got) {
			t.Fatal("no ownership of verified policy")
		}
		for _, k := range []string{strings.Repeat("b", 64), "unknown", "other", "empty"} {
			keys[0] = k
			if round.CanRestore(got) || round.Applied(got) {
				t.Fatal("foreign or ambiguous lock")
			}
		}
		bad := tc.input
		bad.Channel++
		if _, _, e := (ControlJob{Op: "apply", Plan: &round, Target: &bad}).write(); e == nil {
			t.Fatal("substitution")
		}
		id, b, e := (ControlJob{Op: "restore", Plan: &round}).write()
		if id != tc.id || e != nil || !slices.Equal(b, map[uint16][]byte{0xd8: {1, 1, 0, 0, 0x10, 1, 0, 1}, 0x10e: {1, 4, 0, 2, 0, 0, 0}}[id]) {
			t.Fatal("unexpected clear")
		}
	}
}
