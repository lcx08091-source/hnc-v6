// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestTargetDownlink(t *testing.T) {
	for i, tc := range []struct {
		rat           string
		band, channel int
		want          State
	}{
		{"LTE", 1, 0, Observed}, {"LTE", 1, 599, Observed}, {"LTE", 1, 600, Invalid},
		{"LTE", 11, 4950, Invalid}, {"LTE", 3, 19200, Invalid}, {"LTE", 66, 66536, Observed},
		{"LTE", 39, 38649, Observed}, {"LTE", 40, 38649, Invalid}, {"LTE", 41, 41589, Observed},
		{"LTE", 66, -1, Invalid}, {"LTE", 66, 262144, Invalid}, {"LTE", 0, 1, Invalid},
		{"NR", 78, 629000, Observed}, {"NR", 77, 629000, Observed}, {"NR", 78, 654000, Invalid},
		{"NR", 41, 499203, Observed}, {"NR", 41, 499204, Invalid}, {"NR", 41, 538000, Invalid},
		{"NR", 90, 499203, Observed}, {"NR", 90, 538000, Observed}, {"NR", 90, 499201, Invalid},
		{"NR", 80, 345000, Invalid}, {"NR", 1, 422000, Observed}, {"NR", 1, 422001, Invalid},
		{"NR", 1, 422002, Missing}, {"NR", 28, 155608, Missing}, {"NR", 79, 693334, Observed},
		{"NR", 259, 2300000, Observed}, {"NR", 257, 2300000, Invalid}, {"NR", 46, 750000, Missing},
		{"NR", 1, 3279166, Invalid}, {"NR", 513, 630000, Invalid}, {"NR", 78, 0, Invalid},
		{"NR", 511, 630000, Missing}, {"5G", 78, 630000, Invalid},
	} {
		if got := CheckDownlink(tc.rat, tc.band, tc.channel); got != tc.want {
			t.Errorf("raster case %d got %s want %s", i, got, tc.want)
		}
	}
	// In-band downlink, but not usable to establish a primary target.
	for _, tc := range []struct {
		rat           string
		band, channel int
	}{
		{"LTE", 29, 9700}, {"LTE", 66, 67200}, {"LTE", 70, 68436},
		{"LTE", 49, 57000}, {"LTE", 103, 70650}, {"NR", 75, 296000},
	} {
		if _, got := NewTarget(tc.rat, tc.band, tc.channel); got != Missing {
			t.Error("accepted carrier without primary evidence")
		}
	}
}

func TestTargetIdentity(t *testing.T) {
	for _, tc := range []struct {
		rat                   string
		band, channel, maxPCI int
		maxID                 uint64
	}{
		{"LTE", 1, 0, 503, 1<<28 - 1}, {"NR", 78, 632000, 1007, 1<<36 - 1},
	} {
		freq, state := NewTarget(tc.rat, tc.band, tc.channel)
		if state != Observed {
			t.Fatal("missing channel")
		}
		if _, s := freq.WithCell("00101", 123); s != Invalid {
			t.Error("global target without PCI")
		}
		for _, bad := range []int{-1, tc.maxPCI + 1} {
			if _, s := freq.WithPCI(bad); s != Invalid {
				t.Error("bad PCI accepted")
			}
		}
		for _, pci := range []int{0, tc.maxPCI} {
			local, s := freq.WithPCI(pci)
			if s != Observed {
				t.Fatal("valid PCI rejected")
			}
			if _, s := local.WithPCI(2); s != Invalid {
				t.Error("replaced a PCI")
			}
			for _, plmn := range []string{"", "0011", "0010000", "0010X", "00001"} {
				if _, s := local.WithCell(plmn, 123); s != Invalid {
					t.Error("bad PLMN accepted")
				}
			}
			if _, s := local.WithCell("00101", tc.maxID+1); s != Invalid {
				t.Error("truncated cell ID")
			}
			cell, s := local.WithCell("00101", tc.maxID)
			if s != Observed {
				t.Error("valid identity rejected")
			}
			for _, v := range []any{cell, TargetSample{Policy: cell, Serving: cell}} {
				if data, err := json.Marshal(v); err != nil || string(data) != "{}" {
					t.Error("private target in JSON")
				}
			}
			if fmt.Sprintf("%#v", cell) != "[radio target]" || fmt.Sprint(cell) != "[radio target]" {
				t.Error("private target in diagnostics")
			}
		}
	}
}

// All records are synthetic. Run the actual NAS aggregate decoders before
// providing the additional target/role evidence unavailable in a summary.
func TestTargetVerify(t *testing.T) {
	const sec = time.Second
	freq, _ := NewTarget("NR", 78, 632000)
	local, _ := freq.WithPCI(0)
	cell, _ := local.WithCell("00101", 42)
	other, _ := local.WithCell("001001", 42)
	reused, _ := local.WithCell("00101", 43)
	overlap, _ := NewTarget("NR", 77, 632000)
	different, _ := freq.WithPCI(1)
	c := unknownClient(Observed)
	c.readPreferences(map[byte][]byte{0x11: {0x50, 0}}, Report{})
	c.readCells(map[byte][]byte{0x2e: {0xc0, 0xa4, 9, 0}, 0x2f: make([]byte, 22)})
	c.NRLock = readLock(getNRLock, map[byte][]byte{0x10: {1, 0, 0, 0}, 0x12: {1, 0xc0, 0xa4, 9, 0, 0, 0, 0, 0}})
	a := TargetSample{17, c, cell, 2 * sec, cell, 3 * sec, "primary"}
	b := TargetSample{17, c, cell, 4 * sec, cell, 5 * sec, "primary"}
	test := func(want Target, last TargetSample, policy, serving State) {
		t.Helper()
		first := a
		first.Policy = want
		if got := want.Verify(17, sec, 6*sec, first, last); got != (TargetResult{policy, serving}) {
			t.Errorf("got %+v, expected %s/%s", got, policy, serving)
		}
	}
	test(cell, b, Observed, Observed)
	for _, id := range []Target{other, reused, different, overlap} {
		last := b
		last.Serving = id
		test(cell, last, Observed, Ambiguous)
	}
	last := b
	last.Serving = local
	test(cell, last, Observed, Missing)
	last.Serving = freq
	test(local, last, Ambiguous, Missing)
	last.Policy = freq
	last.Serving = different
	test(freq, last, Observed, Observed)
	last.Policy = local
	last.Serving = reused
	test(local, last, Observed, Observed) // PCI scope alone makes no claim about the cell.
	last = b
	last.Policy = Target{}
	test(cell, last, Missing, Observed)
	last = b
	last.Client.NRLock = readLock(getNRLock, map[byte][]byte{2: {0, 0, 0, 0}})
	test(cell, last, Missing, Observed)
	last.Client.NRLock = "unlocked"
	test(cell, last, Ambiguous, Observed)
	last = b
	last.Client.NRServing = false
	last.Client.LTEServing = true
	test(cell, last, Observed, Missing)
	last.Client.Mode = "lte"
	test(cell, last, Missing, Missing)
	for _, role := range []string{"neighbor", "secondary", "serving", ""} {
		last = b
		last.Role = role
		test(cell, last, Observed, Missing)
	}
	last = b
	last.Binding++
	test(cell, last, Ambiguous, Ambiguous)
	last = b
	last.Client.Binding = Denied
	test(cell, last, Ambiguous, Ambiguous)
	last = b
	last.PolicyAt = a.PolicyAt
	test(cell, last, Missing, Observed)
	last = b
	last.ServingAt = a.ServingAt
	test(cell, last, Observed, Missing)
	last.ServingAt = 7 * sec
	test(cell, last, Observed, Missing)
	if g := cell.Verify(17, sec, 19*sec, a, b); g != (TargetResult{Missing, Missing}) {
		t.Error("stale evidence")
	}
	if g := cell.Verify(17, 3*sec, 6*sec, a, b); g != (TargetResult{Missing, Missing}) {
		t.Error("pre-trial cache accepted")
	}
	if g := cell.Verify(0, sec, 6*sec, a, b); g != (TargetResult{Ambiguous, Ambiguous}) {
		t.Error("missing mapping")
	}
}

func TestTargetLTENoImpliedLock(t *testing.T) {
	// Synthesized LTE service and empty-list lock response on the same client.
	const sec = time.Second
	c := unknownClient(Observed)
	c.readPreferences(map[byte][]byte{0x11: {0x10, 0}}, Report{})
	c.readCells(map[byte][]byte{0x13: wire(intraBody)})
	c.LTELock = readLock(getLTELock, map[byte][]byte{0x10: {0}})
	freq, _ := NewTarget("LTE", 1, 101)
	tuple, _ := freq.WithPCI(5)
	a := TargetSample{33, c, tuple, 2 * sec, tuple, 3 * sec, "primary"}
	b := TargetSample{33, c, tuple, 4 * sec, tuple, 5 * sec, "primary"}
	if r := tuple.Verify(33, sec, 6*sec, a, b); r != (TargetResult{Missing, Observed}) {
		t.Error("empty LTE lock list must not establish an active lock")
	}
	c.LTELock = readLock(getLTELock, map[byte][]byte{0x10: {1, 5, 0, 101, 0}})
	a.Client, b.Client = c, c
	if r := tuple.Verify(33, sec, 6*sec, a, b); r != (TargetResult{Observed, Observed}) {
		t.Error("valid synthetic LTE target not confirmed")
	}
	a.Client.LTEServing = false
	if r := tuple.Verify(33, sec, 6*sec, a, b); r != (TargetResult{Observed, Missing}) {
		t.Error("absent registration treated as proof of service")
	}
}

func FuzzTarget(f *testing.F) {
	f.Add("NR", 78, 632000, 0, "00101", uint64(0))
	f.Add("LTE", 1, 0, 503, "001001", uint64(1<<28-1))
	f.Fuzz(func(t *testing.T, rat string, band, channel, pci int, plmn string, id uint64) {
		target, state := NewTarget(rat, band, channel)
		if state != Observed {
			if target != (Target{}) {
				t.Fatal("failure retained a target")
			}
			return
		}
		p, state := target.WithPCI(pci)
		if state != Observed {
			return
		}
		cell, state := p.WithCell(plmn, id)
		if state == Observed && (cell == target || cell == p || cell.cell != id || cell.plmn != plmn) {
			t.Fatal("identity narrowed incorrectly")
		}
	})
}
