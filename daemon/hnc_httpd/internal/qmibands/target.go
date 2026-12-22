// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"fmt"
	"time"
)

// Target is an in-process comparison value only. Do not persist it, send it
// across the worker boundary, or use it as a command. A PCI is optional and
// is never a substitute for a global cell identity.
type Target struct {
	rat           string
	band, channel int
	pci           int // -1 means a frequency-only request. PCI 0 is valid.
	plmn          string
	cell          uint64
}

// Redact formatting, including diagnostic %#v. No fields are JSON-exported.
func (Target) Format(s fmt.State, verb rune) { fmt.Fprint(s, "[radio target]") }

// NewTarget accepts an explicit downlink carrier for a primary-serving target.
// Never select a band just by looking up a channel: n77 and n78 overlap.
func NewTarget(rat string, band, channel int) (Target, State) {
	if state := CheckDownlink(rat, band, channel); state != Observed {
		return Target{}, state
	}
	// Supplemental downlinks, LTE LAA, sidelink and CA-only extensions
	// must not be treated as stand-alone primary carriers.
	switch band {
	case 29, 67, 75, 76:
		return Target{}, Missing
	}
	if rat == "LTE" {
		switch band {
		case 6, 23, 32, 46, 47, 49, 69, 103:
			return Target{}, Missing
		}
		// B70 can require aggregation from 2005 or 2010 MHz depending
		// on duplex separation. We have no such metadata in this path.
		if band == 66 && channel >= 67136 || band == 70 && channel >= 68436 {
			return Target{}, Missing
		}
	}
	return Target{rat: rat, band: band, channel: channel, pci: -1}, Observed
}

// WithPCI narrows the target. A second call cannot silently replace a PCI.
func (t Target) WithPCI(pci int) (Target, State) {
	if t.rat == "" || t.pci >= 0 || pci < 0 || pci > 1007 || t.rat == "LTE" && pci > 503 {
		return Target{}, Invalid
	}
	t.pci = pci
	return t, Observed
}

// WithCell adds an already verified public-network ECGI or NCGI. The caller
// must have a complete identity from a single authorized measurement. Never
// infer it from the PCI, a neighbor count, or the current data subscription.
func (t Target) WithCell(plmn string, id uint64) (Target, State) {
	if t.rat == "" || t.pci < 0 || t.plmn != "" || len(plmn) < 5 || len(plmn) > 6 ||
		plmn[:3] == "000" || id >= 1<<36 || t.rat == "LTE" && id >= 1<<28 {
		return Target{}, Invalid
	}
	for _, c := range plmn {
		if c < '0' || c > '9' {
			return Target{}, Invalid
		}
	}
	t.plmn, t.cell = plmn, id
	return t, Observed
}

// TargetSample is supplied by a local adapter for one validated NAS client.
// Binding is a nonzero, transient generation of the verified Android-to-NAS
// mapping, invalidated by a change to either SIM or the active data path.
// Neither the NAS index nor the Android slot number constitutes a binding.
// Both timestamps use elapsed time since boot, never the cache retrieval time.
type TargetSample struct {
	Binding   uint64        `json:"-"`
	Client    DualClient    `json:"-"`
	Policy    Target        `json:"-"` // exact independently decoded GET, not the request or ACK
	PolicyAt  time.Duration `json:"-"`
	Serving   Target        `json:"-"` // one measured carrier, not a merged tuple
	ServingAt time.Duration `json:"-"`
	Role      string        `json:"-"`
}

// TargetResult deliberately separates what was selected from where the
// device was seen. Neither observation is a qualification for future writes.
type TargetResult struct {
	Policy  State
	Serving State
}

func (t Target) checkSample(s TargetSample) TargetResult {
	lock, registered, mode := s.Client.NRLock, s.Client.NRServing, "nr"
	if t.rat == "LTE" {
		lock, registered, mode = s.Client.LTELock, s.Client.LTEServing, "lte"
	}
	if s.Client.Mode != "lte_nr" && s.Client.Mode != mode {
		return TargetResult{Policy: Missing, Serving: Missing}
	}
	out := TargetResult{Policy: Missing, Serving: Missing}
	switch {
	case lock == "unlocked":
		out.Policy = Ambiguous
	case lock == "locked" && s.Policy.rat != "":
		// A broader or narrower setting is also a mismatch.
		if s.Policy == t {
			out.Policy = Observed
		} else {
			out.Policy = Ambiguous
		}
	}
	c := s.Serving
	switch {
	case s.Client.Cells != Observed || !registered || s.Role != "primary" || c.rat == "":
		// An LTE anchor or secondary NR component cannot prove primary NR service.
	case c.rat != t.rat || c.band != t.band || c.channel != t.channel:
		out.Serving = Ambiguous
	case t.pci >= 0 && c.pci < 0:
		// Missing PCI cannot be interpreted as PCI 0.
	case t.pci >= 0 && c.pci != t.pci:
		out.Serving = Ambiguous
	case t.plmn != "" && c.plmn == "":
		// Even an exact channel/PCI match is not a confirmed ECGI/NCGI.
	case t.plmn != "" && (t.plmn != c.plmn || t.cell != c.cell):
		out.Serving = Ambiguous
	default:
		out.Serving = Observed
	}
	return out
}

// Verify compares two independent post-change observations against the
// original binding. As in the radio assessment, reject stale (>15s) samples.
func (t Target) Verify(binding uint64, changed, now time.Duration, first, last TargetSample) TargetResult {
	if t.rat == "" || changed <= 0 || now <= changed {
		return TargetResult{Policy: Invalid, Serving: Invalid}
	}
	if binding == 0 || first.Binding != binding || last.Binding != binding ||
		first.Client.Binding != Observed || last.Client.Binding != Observed {
		return TargetResult{Policy: Ambiguous, Serving: Ambiguous}
	}
	a, b := t.checkSample(first), t.checkSample(last)
	compare := func(earlier, later State, x, y time.Duration) State {
		if x <= changed || y <= x || y > now || now-x > 15*time.Second {
			return Missing
		}
		if earlier == Ambiguous || later == Ambiguous {
			return Ambiguous
		}
		if earlier != Observed || later != Observed {
			return Missing
		}
		return Observed
	}
	return TargetResult{
		Policy:  compare(a.Policy, b.Policy, first.PolicyAt, last.PolicyAt),
		Serving: compare(a.Serving, b.Serving, first.ServingAt, last.ServingAt),
	}
}
