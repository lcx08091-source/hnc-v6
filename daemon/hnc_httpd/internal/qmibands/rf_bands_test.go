// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"encoding/json"
	"testing"
)

func TestRFBandsObservation(t *testing.T) {
	lte, nr := []int{1, 3, 41, 66, 71}, []int{1, 41, 78, 101, 257}
	legacy := []byte{1, 8, 120, 0, 0, 0}
	// Synthetic rows include an unrelated RAT and two carriers in one NR
	// band. Only the extended list should contribute when both are present.
	ext := []byte{6,
		12, 13, 1, 1, 2, 3, 4,
		8, 161, 0, 5, 6, 7, 8,
		4, 40, 0, 0, 0, 0, 0,
		12, 3, 1, 0, 0, 0, 0,
		12, 13, 1, 0xff, 0xff, 0xff, 0xff,
		8, 149, 0, 0, 0, 0, 0,
	}
	for _, tc := range []struct {
		fields map[byte][]byte
		want   string
	}{
		{map[byte][]byte{1: legacy}, `{"lte":[1],"nr":[]}`},
		{map[byte][]byte{1: {1, 12, 3, 1, 0, 0}}, `{"lte":[],"nr":[41]}`},
		{map[byte][]byte{2: {0, 0, 0, 0}, 1: legacy, 0x11: ext, 0x12: {0}}, `{"lte":[41,66],"nr":[41,78]}`},
		{map[byte][]byte{1: {4, 8, 168, 0, 0, 0, 12, 250, 0, 0, 0, 12, 21, 1, 0, 0, 12, 60, 1, 0, 0}},
			`{"lte":[71],"nr":[1,101,257]}`},
	} {
		got, err := decodeRFBands(tc.fields, lte, nr)
		if err != nil || !got.Valid(lte, nr) {
			t.Fatalf("rejected valid RF observation: %v", err)
		}
		wire, err := json.Marshal(got)
		if err != nil || string(wire) != tc.want {
			t.Fatal("expected only two sorted, deduplicated band arrays")
		}
	}
}

func TestRFBandsRejectPartial(t *testing.T) {
	legacy := []byte{1, 8, 120, 0, 0, 0}
	for _, tc := range []struct {
		name   string
		fields map[byte][]byte
		want   error
	}{
		{"only result", map[byte][]byte{2: {0, 0, 0, 0}}, errMissing},
		{"failed result", map[byte][]byte{2: {1, 0, 5, 0}, 1: legacy}, errMalformed},
		{"no interfaces", map[byte][]byte{0x11: {0}, 1: legacy}, errMissing},
		{"other RAT", map[byte][]byte{1: {1, 5, 80, 0, 0, 0}}, errMissing},
		{"no service", map[byte][]byte{1: {1, 0, 0, 0, 0, 0}}, errMissing},
		{"missing count", map[byte][]byte{1: {}}, errMalformed},
		{"truncated extended", map[byte][]byte{0x11: legacy, 1: legacy}, errMalformed},
		{"zero length extended", map[byte][]byte{0x11: nil, 1: legacy}, errMalformed},
		{"trailing bytes", map[byte][]byte{1: {0, 1}}, errMalformed},
		{"unknown RAT", map[byte][]byte{1: {2, 8, 120, 0, 0, 0, 0xfe, 120, 0, 0, 0}}, errMalformed},
		{"class in wrong RAT", map[byte][]byte{1: {1, 8, 250, 0, 0, 0}}, errMalformed},
		{"reserved NR class", map[byte][]byte{1: {2, 8, 120, 0, 0, 0, 12, 46, 1, 0, 0}}, errMalformed},
		{"out of range", map[byte][]byte{1: {1, 12, 255, 255, 0, 0}}, errMalformed},
		{"band missing from DMS", map[byte][]byte{1: {2, 8, 120, 0, 0, 0, 12, 13, 1, 0, 0}}, errMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decodeRFBands(tc.fields, []int{1}, []int{41})
			if err != tc.want || got.LTE != nil || got.NR != nil {
				t.Fatalf("failed to reject entire observation, error %v", err)
			}
		})
	}
}

func TestRFBandsWorkerBoundary(t *testing.T) {
	for _, b := range []RFBands{
		{[]int{}, []int{}}, {nil, []int{78}}, {[]int{1}, nil},
		{[]int{1, 1}, []int{}}, {[]int{}, []int{78, 41}},
		{[]int{15}, []int{}}, {[]int{}, []int{99}}, // DMS only, no known RF class
		{[]int{2}, []int{}}, {[]int{}, []int{1}}, // known classes, absent from DMS
	} {
		if b.Valid([]int{1, 15}, []int{41, 78, 99}) {
			t.Fatal("accepted malformed or unobserved RF bands")
		}
	}
	b := RFBands{[]int{1}, []int{41}}
	if b.Valid([]int{1, 1}, []int{41}) || b.Valid([]int{1}, []int{41, 513}) {
		t.Fatal("accepted invalid hardware lists")
	}
}
