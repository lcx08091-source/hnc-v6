// SPDX-License-Identifier: GPL-3.0-only
package qmibands

// TargetOptions describes acceptable *input* bands. It contains neither
// measured channels nor a claim that any of these cells is reachable.
// Band-only selection is independent (e.g. B66 on a 16-bit LTE reader).
type TargetOptions struct {
	LTE []int         `json:"lte"`
	NR  []int         `json:"nr"`
	SCS map[int][]int `json:"scs,omitempty"` // NR band -> allowed SSB spacings in kHz
}

// DownlinkOptions is for Android selection channels, not NAS SSB targets.
// A primary-capable range may have an unusable upper tail (e.g. B66).
func DownlinkOptions(lte, nr []int) TargetOptions {
	out := TargetOptions{LTE: []int{}, NR: []int{}}
	for _, b := range lte {
		if _, state := NewTarget("LTE", b, lteDL[b].first); state == Observed {
			out.LTE = append(out.LTE, b)
		}
	}
	for _, b := range nr {
		if _, state := NewTarget("NR", b, nrDL[b].first); state == Observed {
			out.NR = append(out.NR, b)
		}
	}
	return out
}

var ssbSpacings = [...]struct{ khz, code int }{{15, 0}, {30, 1}, {120, 3}, {240, 4}}

// SSBCode translates the user unit to the NAS enumeration.
func SSBCode(khz int) (int, bool) {
	for _, s := range ssbSpacings {
		if s.khz == khz {
			return s.code, true
		}
	}
	return 0, false
}

// CellOptions uses the final, permission-filtered per-slot offer. The
// exact channel and spacing must still pass Plan before any write.
func (s ControlSnapshot) CellOptions(o ControlOptions) TargetOptions {
	out := TargetOptions{LTE: []int{}, NR: []int{}}
	if o.LTECell {
		for _, b := range o.LTE {
			if s.hasLTETarget(b) {
				out.LTE = append(out.LTE, b)
			}
		}
	}
	if o.NRCell {
		out.SCS = make(map[int][]int)
		for _, b := range o.SA {
			for _, spacing := range ssbSpacings {
				if _, ok := ssbRaster[[2]int{b, spacing.code}]; ok || spacing.code == 0 && len(ssbDiscrete[b]) != 0 {
					out.SCS[b] = append(out.SCS[b], spacing.khz)
				}
			}
			if len(out.SCS[b]) != 0 {
				out.NR = append(out.NR, b)
			}
		}
	}
	return out
}

func (s ControlSnapshot) hasLTETarget(b int) bool {
	r := lteDL[b]
	if _, state := NewTarget("LTE", b, r.first); state != Observed {
		return false
	}
	if s.LTEFull {
		return true
	}
	g := cellGoal{Band: b, Channel: r.first}
	if g.d7Unambiguous(s.LTE) {
		return true
	}
	// If the start aliases a high band, a usable part can only start
	// immediately after an alias interval. Include disabled hardware bands.
	for _, other := range s.LTE {
		high, ok := lteDL[other]
		if !ok || other < 65 {
			continue
		}
		g.Channel = (high.last + 1) & 0xffff
		if g.Channel > r.first && g.Channel <= r.last && g.d7Unambiguous(s.LTE) {
			return true
		}
	}
	return false
}
