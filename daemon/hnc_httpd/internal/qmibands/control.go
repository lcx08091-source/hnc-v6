// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
)

// DataRoute is corroboration, never authority for addressing a NAS client.
// Older DSD services return a DDS without saying which Android role it serves.
type DataRoute struct {
	DDS       int
	Temporary bool
	Untyped   bool `json:",omitzero"`
}

func (d DataRoute) valid(uim [2]int) bool {
	if d.DDS == 0 {
		return !d.Temporary && !d.Untyped
	}
	return d.DDS >= 1 && d.DDS <= 2 && uim[d.DDS-1] != 0 && !(d.Temporary && d.Untyped)
}

// ControlSnapshot is private to the worker, recovery journal and controller.
// It contains a full, restorable preference mask. Only Options may be served
// to WebUI. UIM indexes indicate a candidate route, never a write grant.
type ControlSnapshot struct {
	LTE, NR []int
	UIM     [2]int
	DataRoute
	Profiles                               [2]trialPolicy
	NRAckOnly                              [2]bool `json:",omitzero"` // receipt-only is a subset of unknown, never empty
	LTEKeys, NRKeys                        [2]string
	LTEFull, BandsWrite, LTEWrite, NRWrite bool
}

// ControlOptions lists currently enabled bands, not a way to enable bands
// outside the user's baseline. Locks unknown to HNC cannot be cleared.
type ControlOptions struct {
	LTE      []int  `json:"lte"`
	SA       []int  `json:"sa"`
	NSA      []int  `json:"nsa"`
	LTEState string `json:"lte_state"`
	NRState  string `json:"nr_state"`
	LTEFull  bool   `json:"lte_full"`
	BandLTE  bool   `json:"band_lte"`
	BandSA   bool   `json:"band_sa"`
	BandNSA  bool   `json:"band_nsa"`
	LTECell  bool   `json:"lte_cell"`
	NRCell   bool   `json:"nr_cell"`
}

// CellInput is transient. Both the caller and worker validate it. The
// public request decoder must distinguish zero (a real PCI) from absence.
// SCS is the NAS enumeration. Omit PCI or SCS internally using -1.
type CellInput struct{ Band, Channel, PCI, SCS int }

func (CellInput) Format(s fmt.State, verb rune) { fmt.Fprint(s, "[radio input]") }

// ControlPlan stores only the original profiles, the band subset or the
// comparison digest of a cell policy, never the channel or PCI itself.
type ControlPlan struct {
	Base       ControlSnapshot
	Client     int // NAS primary (1) or secondary (2), not Android slot
	Family     string
	AckTrial71 bool   `json:",omitempty,omitzero"`
	Keep       []int  `json:",omitempty"`
	Key        string `json:",omitempty"`
}

func isKey(k string) bool {
	if len(k) != 64 || strings.ToLower(k) != k {
		return false
	}
	_, err := hex.DecodeString(k)
	return err == nil
}
func lockSummary(k string) string {
	if k == "empty" || k == "unknown" {
		return k
	}
	if k == "other" || isKey(k) {
		return "occupied"
	}
	return ""
}

func (s ControlSnapshot) report() (DualReport, bool) {
	r := DualReport{Report: Report{Hardware: Observed, Policy: Unavailable, LTE: s.LTE, NR: s.NR}}
	if !s.DataRoute.valid(s.UIM) || s.UIM[0] == s.UIM[1] || len(s.LTE) == 0 || len(s.NR) == 0 || !r.Report.Valid() {
		return DualReport{}, false
	}
	for i, slot := range s.UIM {
		p := s.Profiles[i]
		if s.NRAckOnly[i] && (slot == 0 || s.NRKeys[i] != "unknown") {
			return DualReport{}, false
		}
		if slot == 0 {
			if p != (trialPolicy{}) || s.LTEKeys[i] != "" || s.NRKeys[i] != "" {
				return DualReport{}, false
			}
			r.Clients[i] = unknownClient(Missing)
			continue
		}
		if slot < 1 || slot > 2 || lockSummary(s.LTEKeys[i]) == "" || lockSummary(s.NRKeys[i]) == "" ||
			!p.HasLegacy && p.Legacy != [8]byte{} {
			return DualReport{}, false
		}
		c := unknownClient(Observed)
		f := map[byte][]byte{0x11: p.Mode[:], 0x23: p.LTE[:], 0x2c: p.SA[:], 0x2d: p.NSA[:]}
		if p.HasLegacy {
			f[0x15] = p.Legacy[:]
		}
		c.readPreferences(f, r.Report)
		if c.Mode == "unknown" || c.LTE == nil && !c.LTEConflict || c.SA == nil || c.NSA == nil {
			return DualReport{}, false
		}
		r.Clients[i] = c
	}
	return r, r.Valid()
}

func (s ControlSnapshot) Valid() bool { _, ok := s.report(); return ok }

func (s ControlSnapshot) sameDevice(b ControlSnapshot) bool {
	return s.UIM == b.UIM && slices.Equal(s.LTE, b.LTE) && slices.Equal(s.NR, b.NR)
}
func (s ControlSnapshot) Same(b ControlSnapshot) bool {
	return s.sameDevice(b) && s.DataRoute == b.DataRoute && s.LTEFull == b.LTEFull && s.BandsWrite == b.BandsWrite && s.LTEWrite == b.LTEWrite && s.NRWrite == b.NRWrite &&
		s.Profiles == b.Profiles && s.NRAckOnly == b.NRAckOnly && s.LTEKeys == b.LTEKeys && s.NRKeys == b.NRKeys
}

func (s ControlSnapshot) Options(client int) (ControlOptions, bool) {
	r, ok := s.report()
	if !ok || client < 1 || client > 2 || s.UIM[client-1] == 0 {
		return ControlOptions{}, false
	}
	i := client - 1
	// A single-RAT policy has no list for the other RAT. Keep that
	// distinct from a missing/malformed list on the WebUI wire.
	selected := func(family string) []int {
		p, err := PreviewBands(r, i, family, nil)
		if err != nil {
			return []int{}
		}
		return p.Kept
	}
	o := ControlOptions{LTE: selected("lte"), SA: selected("sa"), NSA: selected("nsa"), LTEFull: s.LTEFull,
		LTEState: lockSummary(s.LTEKeys[i]), NRState: lockSummary(s.NRKeys[i])}
	if o.LTEState == "occupied" || o.NRState == "occupied" || r.Clients[i].LTEConflict {
		return o, true
	}
	o.BandLTE = s.BandsWrite && len(o.LTE) > 1
	o.BandSA = s.BandsWrite && len(o.SA) > 1
	o.BandNSA = s.BandsWrite && len(o.NSA) > 1
	o.LTECell = s.LTEWrite && o.LTEState == "empty" && len(o.LTE) > 0
	o.NRCell = s.NRWrite && o.NRState == "empty" && len(o.SA) > 0
	return o, true
}

func (s ControlSnapshot) lteGET() uint16 {
	if s.LTEFull {
		return getLTEFullLock
	}
	return getLTELock
}
func (p ControlPlan) cellGET() uint16 {
	switch p.Family {
	case "lte_pci":
		return p.Base.lteGET()
	case "nr_channel", "nr_pci":
		return getNRLock
	}
	return 0
}

func (s ControlSnapshot) Plan(client int, family string, keep []int, target *CellInput) (ControlPlan, error) {
	return s.plan(client, family, keep, target, false)
}

func (s ControlSnapshot) plan(client int, family string, keep []int, target *CellInput, ackTrial bool) (ControlPlan, error) {
	p := ControlPlan{Base: s, Client: client, Family: family, Keep: slices.Clone(keep), AckTrial71: ackTrial}
	p.Base.LTE = slices.Clone(s.LTE)
	p.Base.NR = slices.Clone(s.NR)
	if p.cellGET() != 0 {
		if target == nil || keep != nil {
			return ControlPlan{}, ErrBandSelection
		}
		g, err := p.goal(target)
		if err != nil {
			return ControlPlan{}, err
		}
		p.Key, err = g.expectedKey(p.cellGET(), s.LTE)
		if err != nil {
			return ControlPlan{}, err
		}
	} else if target != nil || len(keep) == 0 {
		return ControlPlan{}, ErrBandSelection
	} else {
		slices.Sort(p.Keep)
	}
	if !p.Valid() {
		return ControlPlan{}, ErrBandSelection
	}
	return p, nil
}

func (p ControlPlan) goal(input *CellInput) (cellGoal, error) {
	o, ok := p.Base.Options(p.Client)
	if !ok || input == nil {
		return cellGoal{}, ErrBandUnavailable
	}
	g := cellGoal{Band: input.Band, Channel: input.Channel, PCI: input.PCI, SCS: input.SCS}
	switch p.Family {
	case "lte_pci":
		if !o.LTECell || !slices.Contains(o.LTE, g.Band) {
			return cellGoal{}, ErrBandUnavailable
		}
		g.RAT = "lte"
	case "nr_pci", "nr_channel":
		if !p.eligibleNR71(o) || !slices.Contains(o.SA, g.Band) || (p.Family == "nr_channel") != (g.PCI == -1) {
			return cellGoal{}, ErrBandUnavailable
		}
		g.RAT = "nr"
	default:
		return cellGoal{}, ErrBandSelection
	}
	if !g.valid() {
		return cellGoal{}, ErrBandSelection
	}
	return g, nil
}

// Derive both the exact wire value and expected readback from the saved
// mask. Mirror changes are compared, never sent using a second SET tag.
func (p ControlPlan) desired() (ControlSnapshot, bool) {
	s := p.Base
	o, ok := s.Options(p.Client)
	if !ok || p.AckTrial71 && p.cellGET() != getNRLock {
		return ControlSnapshot{}, false
	}
	i := p.Client - 1
	if id := p.cellGET(); id != 0 {
		if !isKey(p.Key) || p.Keep != nil {
			return ControlSnapshot{}, false
		}
		if id == getNRLock {
			s.NRKeys[i] = p.Key
			s.NRAckOnly[i] = false
			return s, p.eligibleNR71(o)
		}
		s.LTEKeys[i] = p.Key
		return s, o.LTECell
	}
	if p.Key != "" || len(p.Keep) == 0 || !ordered(p.Keep, 512) ||
		!(p.Family == "lte" && o.BandLTE || p.Family == "sa" && o.BandSA || p.Family == "nsa" && o.BandNSA) {
		return ControlSnapshot{}, false
	}
	r, _ := s.report()
	v, err := PreviewBands(r, i, p.Family, p.Keep)
	if err != nil || len(v.Removed) == 0 {
		return ControlSnapshot{}, false
	}
	narrowProfile(&s.Profiles[i], p.Family, v.Removed)
	return s, true
}

func (p ControlPlan) Valid() bool { _, ok := p.desired(); return ok }
func (p ControlPlan) Applied(current ControlSnapshot) bool {
	s, ok := p.desired()
	return ok && s.Same(current)
}

// Restoration is scoped to the changed field. Comparing all fields on
// apply catches collateral changes. Refusing to touch other fields on
// restore allows recovery even if the peer's preferences changed.
func (p ControlPlan) matchesField(current, expected ControlSnapshot, restoring bool) bool {
	if !current.Valid() || !current.sameDevice(expected) {
		return false
	}
	i := p.Client - 1
	c, w := current.Profiles[i], expected.Profiles[i]
	switch p.Family {
	case "lte":
		return c.LTE == w.LTE && c.HasLegacy == w.HasLegacy &&
			(c.Legacy == w.Legacy || restoring && c.Legacy == p.Base.Profiles[i].Legacy)
	case "sa":
		return c.SA == w.SA
	case "nsa":
		return c.NSA == w.NSA
	case "lte_pci":
		return current.LTEFull == expected.LTEFull && current.LTEKeys[i] == expected.LTEKeys[i]
	case "nr_channel", "nr_pci":
		return current.NRKeys[i] == expected.NRKeys[i] && current.NRAckOnly[i] == expected.NRAckOnly[i]
	}
	return false
}

// Original matches the observed baseline only. For AckTrial71 this may
// mean two identical unknown statuses; no inference of unlock is possible.
func (p ControlPlan) Original(current ControlSnapshot) bool {
	return p.Valid() && p.matchesField(current, p.Base, false)
}

// ExplicitNREmpty accepts a typed unlocked report in place of a bare
// receipt only on the same modem and subscription map as the baseline.
func (p ControlPlan) ExplicitNREmpty(s ControlSnapshot) bool {
	return p.AckTrial71 && p.Valid() && s.Valid() && s.sameDevice(p.Base) &&
		s.NRKeys[p.Client-1] == "empty" && !s.NRAckOnly[p.Client-1]
}

// Replaced reports a definite third value of the field HNC changed.
// Missing capabilities, incomplete GETs, legacy mirror drift, another
// subscription and a new DDS do not establish another writer.
func (p ControlPlan) Replaced(s ControlSnapshot) bool {
	target, ok := p.desired()
	if !ok || !s.Valid() || !s.sameDevice(p.Base) {
		return false
	}
	i := p.Client - 1
	orig, want, seen := p.Base.Profiles[i], target.Profiles[i], s.Profiles[i]
	switch p.Family {
	case "lte":
		return seen.LTE != orig.LTE && seen.LTE != want.LTE
	case "sa":
		return seen.SA != orig.SA && seen.SA != want.SA
	case "nsa":
		return seen.NSA != orig.NSA && seen.NSA != want.NSA
	case "lte_pci":
		return s.LTEFull == p.Base.LTEFull && lockSummary(s.LTEKeys[i]) == "occupied" && s.LTEKeys[i] != p.Key
	case "nr_pci", "nr_channel":
		return lockSummary(s.NRKeys[i]) == "occupied" && s.NRKeys[i] != p.Key
	}
	return false
}

func (p ControlPlan) CanRestore(current ControlSnapshot) bool {
	expected, ok := p.desired()
	if !ok || !p.matchesField(current, expected, true) {
		return false
	}
	switch p.cellGET() {
	case 0:
		return current.BandsWrite
	case getNRLock:
		return current.NRWrite
	default:
		return current.LTEWrite
	}
}
