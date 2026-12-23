//go:build hnc_trial_lab || hnc_kernel_vm

// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"context"
	"fmt"
	"slices"
)

// MappingSample is process-local. Only bound observations from this one
// authorized measurement participate. Compare the original hardware lists,
// both RAT policies and *all* bytes of each mask without serializing them.
type MappingSample struct {
	Clients [2]MappingRAT `json:"-"`
	lte, nr []int
	policy  [2]trialPolicy
}

func (MappingSample) Format(s fmt.State, _ rune) { fmt.Fprint(s, "[private sample]") }

// LTE-only transient observations cannot be used as a baseline or
// evidence of an intact NR configuration.
func (s MappingSample) Complete() bool {
	return len(s.lte) > 0 && len(s.nr) > 0
}

func (s MappingSample) SamePolicy(other MappingSample) bool {
	return s.Complete() && other.Complete() && slices.Equal(s.lte, other.lte) &&
		slices.Equal(s.nr, other.nr) && s.policy == other.policy
}

// Called only by the opt-in lab after an owner, call and location check.
// The caller checks permission again after each snapshot. Never acquire a
// lock or infer permission to change band settings from these reads.
func SampleMapping(ctx context.Context) (MappingSample, bool) {
	return sampleMapping(ctx, openTransport)
}

func sampleMapping(ctx context.Context, open func() (transport, error)) (MappingSample, bool) {
	var snap MappingSample
	var complete, lteOnly [2]bool
	r := inspectClients(ctx, open, true, func(index int, id uint16, fields map[byte][]byte) {
		if id != getPolicy {
			return
		}
		v, err := capturePolicy(fields)
		if err == nil {
			snap.policy[index], complete[index] = v, true
		} else {
			// Some modems omit the disabled NR masks. Validate the rest of the
			// policy, including all present field lengths, without inventing bits.
			l, sa, nsa, err := readPolicy(fields)
			lteOnly[index] = successfulGET(fields) && err == nil && l && (!sa || !nsa) && len(fields[0x23]) == 32
		}
	})
	if ctx.Err() != nil || !r.Valid() || r.Hardware != Observed {
		return MappingSample{}, false
	}
	full := true
	for i, c := range r.Clients {
		if !complete[i] || c.SA == nil || c.NSA == nil {
			if !lteOnly[i] || c.Mode != "lte" || !c.LTEServing {
				return MappingSample{}, false
			}
			full = false
		}
		if c.Binding != Observed || c.LTEConflict || c.LTE == nil || c.LTELock == "locked" || c.NRLock == "locked" ||
			c.Cells != Observed || c.LTEServing == c.NRServing {
			return MappingSample{}, false
		}
		rat := MappingRAT{Mode: c.Mode, Service: "lte"}
		if c.NRServing {
			rat.Service = "nr"
		}
		if !rat.consistent() {
			return MappingSample{}, false
		}
		snap.Clients[i] = rat
	}
	if full {
		snap.lte, snap.nr = r.LTE, r.NR
	}
	return snap, true
}
