// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"errors"
	"slices"
)

var (
	ErrBandUnavailable = errors.New("no comparable selection for this subscription and mode")
	ErrBandSelection   = errors.New("expected a nonempty subset of the selected bands")
)

// BandPreview compares hardware bands against a single bound NAS preference.
// It contains no raw policy, modem identifiers, or authority to change settings.
type BandPreview struct {
	Before  int   `json:"before"`
	Kept    []int `json:"kept"`
	Removed []int `json:"removed"`
}

// PreviewBands uses NAS client order (0 primary, 1 secondary), not Android
// slot order. A nil keep list previews the current selection unchanged. An
// explicit empty list is invalid. Excluded bands can never be enabled here.
func PreviewBands(r DualReport, client int, family string, keep []int) (BandPreview, error) {
	if client < 0 || client >= len(r.Clients) || !r.Valid() || r.Hardware != Observed {
		return BandPreview{}, ErrBandUnavailable
	}
	c := r.Clients[client]
	var hw []int
	var selected *BandSelection
	switch {
	case family == "lte" && (c.Mode == "lte" || c.Mode == "lte_nr"):
		hw, selected = r.LTE, c.LTE
	case family == "sa" && (c.Mode == "nr" || c.Mode == "lte_nr"):
		hw, selected = r.NR, c.SA
	case family == "nsa" && c.Mode == "lte_nr":
		// Non-standalone NR requires an LTE anchor.
		hw, selected = r.NR, c.NSA
	}
	if c.Binding != Observed || selected == nil {
		return BandPreview{}, ErrBandUnavailable
	}
	count := len(hw) - len(selected.Missing)
	if keep != nil && (len(keep) == 0 || len(keep) > count) {
		return BandPreview{}, ErrBandSelection
	}
	// Walk the validated, ordered capability list. Counting matches also
	// rejects duplicates, out-of-range inputs and reserved bits.
	want := slices.Clone(keep)
	slices.Sort(want)
	p := BandPreview{Before: count, Kept: make([]int, 0, count), Removed: []int{}}
	for _, n := range hw {
		if _, excluded := slices.BinarySearch(selected.Missing, n); excluded {
			continue
		}
		if keep == nil || (len(p.Kept) < len(want) && want[len(p.Kept)] == n) {
			p.Kept = append(p.Kept, n)
		} else {
			p.Removed = append(p.Removed, n)
		}
	}
	if keep != nil && len(p.Kept) != len(keep) {
		return BandPreview{}, ErrBandSelection
	}
	return p, nil
}
