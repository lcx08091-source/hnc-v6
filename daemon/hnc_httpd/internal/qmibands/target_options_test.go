// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"slices"
	"testing"
)

func TestTargetOptionsByReader(t *testing.T) {
	o := ControlOptions{LTECell: true, NRCell: true,
		LTE: []int{1, 3, 29, 32, 41, 66}, SA: []int{1, 29, 34, 41, 78, 80, 257}}
	// A disabled B65 still aliases the entire B1 range. B3 retains a
	// usable tail despite B66. Supplemental downlinks are never primary.
	s := ControlSnapshot{LTE: []int{1, 3, 29, 32, 41, 65, 66}}
	got := s.CellOptions(o)
	if !slices.Equal(got.LTE, []int{3, 41}) ||
		!slices.Equal(got.NR, []int{1, 34, 41, 78, 257}) ||
		!slices.Equal(got.SCS[34], []int{15, 30}) ||
		!slices.Equal(got.SCS[41], []int{15, 30}) ||
		!slices.Equal(got.SCS[78], []int{30}) ||
		!slices.Equal(got.SCS[257], []int{120, 240}) {
		t.Fatalf("unexpected NAS candidates %+v", got)
	}
	s.LTEFull = true
	got = s.CellOptions(o)
	sys := DownlinkOptions(o.LTE, o.SA)
	if !slices.Equal(got.LTE, []int{1, 3, 41, 66}) || !slices.Equal(sys.LTE, got.LTE) ||
		!slices.Equal(sys.NR, got.NR) || len(sys.SCS) > 0 {
		t.Fatalf("wrong downlink options %+v %+v", got, sys)
	}
	o.LTECell, o.NRCell = false, false
	if blocked := s.CellOptions(o); blocked.LTE == nil || blocked.NR == nil || len(blocked.LTE)+len(blocked.NR)+len(blocked.SCS) != 0 {
		t.Fatal("unavailable families exposed")
	}
}

func TestTargetOptionsD7Coverage(t *testing.T) {
	// Exhaustive channel comparison within a few representative devices.
	for _, hw := range [][]int{{1, 3, 41, 66}, {1, 2, 3, 4, 5, 65, 66, 67, 68, 69, 70}, {1, 3, 41, 256}} {
		s := ControlSnapshot{LTE: hw}
		for _, b := range hw {
			r := lteDL[b]
			want := false
			for n := r.first; n <= r.last; n++ {
				g := cellGoal{RAT: "lte", Band: b, Channel: n, PCI: 0, SCS: -1}
				if g.valid() && g.d7Unambiguous(hw) {
					want = true
					break
				}
			}
			if s.hasLTETarget(b) != want {
				t.Errorf("incorrect LTE option for B%d in %v", b, hw)
			}
		}
	}
}
