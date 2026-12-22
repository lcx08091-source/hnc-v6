// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"errors"
	"slices"
	"testing"
)

func bandTrialTLVs() (map[byte][]byte, [2]map[byte][]byte) {
	f := fixtureGT7()
	hw := map[byte][]byte{2: make([]byte, 4), 0x12: []byte(f.hardware[0]), 0x13: []byte(f.hardware[1])}
	var pair [2]map[byte][]byte
	for i, p := range f.profiles {
		pair[i] = map[byte][]byte{2: make([]byte, 4), 0x11: p.mode[:], 0x23: p.lte[:], 0x2c: p.sa[:], 0x2d: p.nsa[:]}
	}
	return hw, pair
}

func trialFixture(t *testing.T) trialSnapshot {
	t.Helper()
	hw, pair := bandTrialTLVs()
	s, err := captureBands(hw, pair, [2]uint64{100, 200})
	if err != nil {
		t.Fatal(err)
	}
	// The transport can reuse its backing bytes immediately.
	for _, f := range []map[byte][]byte{hw, pair[0], pair[1]} {
		for _, b := range f {
			clear(b)
		}
	}
	return s
}

func TestTrialMasksBoundToFamilyAndClient(t *testing.T) {
	base := trialFixture(t)
	frame := fixtureGT7()
	if len(base.LTE) != 16 || len(base.NR) != 12 {
		t.Fatal("hardware list lost")
	}
	for i, p := range base.Profiles {
		orig := frame.profiles[i]
		if p.LTE != orig.lte || p.Mode != orig.mode || p.SA != orig.sa || p.NSA != orig.nsa {
			t.Fatal("captured data aliased transport")
		}
	}
	for i := range 2 {
		for _, family := range []string{"lte", "sa", "nsa"} {
			// Independent known byte vectors. Preserve B66/n78 and hidden
			// reserved bits in the same byte and outside the hardware list.
			want := base
			dst := &want.Profiles[i]
			keep := []int{78}
			if family == "lte" {
				keep = []int{66}
				dst.LTE = [32]byte{8: 2, 31: byte(1 + i)}
			} else {
				nr := [64]byte{9: 0x20}
				if family == "sa" {
					nr[5] = 0x80 // fixtureGT7 marks this bit only on SA.
					nr[63] = byte(5 + i)
					dst.SA = nr
				} else {
					nr[63] = byte(11 + i)
					dst.NSA = nr
				}
			}
			got, err := (bandIntent{base, i, family, keep}).target()
			if err != nil || !got.same(want) {
				t.Fatal("wrong byte profile", family, i, err)
			}
		}
	}
	for _, bad := range []bandIntent{
		{base, 1, "sa", []int{20}}, {base, 1, "nsa", []int{40, 78}},
		{base, 0, "lte", nil}, {base, 0, "sa", base.NR}, {base, 0, "lte", []int{}},
		{base, 2, "lte", []int{3}}, {base, 0, "private", []int{78}},
	} {
		if _, err := bad.target(); err == nil {
			t.Fatal("unsafe or no-op selection accepted")
		}
	}
}

func TestTrialRejectsIncompleteCapture(t *testing.T) {
	for _, tag := range []byte{2, 0x11, 0x23, 0x2c, 0x2d} {
		for i := range 2 {
			hw, pair := bandTrialTLVs()
			pair[i][tag] = pair[i][tag][:len(pair[i][tag])-1]
			if _, err := captureBands(hw, pair, [2]uint64{1, 2}); !errors.Is(err, errTrialUnsafe) {
				t.Fatal(i, tag, err)
			}
		}
	}
	for _, bad := range [][2]uint64{{0, 2}, {1, 0}, {2, 2}} {
		hw, pair := bandTrialTLVs()
		if _, err := captureBands(hw, pair, bad); err == nil {
			t.Fatal("invalid binding", bad)
		}
	}
	hw, pair := bandTrialTLVs()
	pair[0][0x15] = slices.Clone(pair[0][0x23][:8])
	base, err := captureBands(hw, pair, [2]uint64{1, 2})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (bandIntent{base, 0, "lte", []int{1}}).target(); err == nil {
		t.Fatal("ambiguous legacy LTE policy")
	}
	got, err := (bandIntent{base, 0, "sa", []int{78}}).target()
	if err != nil || !got.Profiles[0].HasLegacy || !slices.Equal(got.Profiles[0].Legacy[:], pair[0][0x15]) {
		t.Fatal("lost unrelated legacy field")
	}
	hw[2][0] = 1
	if _, err := captureBands(hw, pair, [2]uint64{1, 2}); err == nil {
		t.Fatal("rejected hardware GET accepted")
	}
	hw[2][0] = 0
	pair[1][0x2d] = make([]byte, 64)
	pair[1][0x2d][63] = 1
	if _, err := captureBands(hw, pair, [2]uint64{1, 2}); err == nil {
		t.Fatal("reserved bit accepted as active band")
	}
}
