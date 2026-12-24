// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"errors"
	"slices"
)

var errTrialUnsafe = errors.New("cannot verify an isolated, reversible band change")

// Private adapter data. Neither the worker's DualReport nor the UI has
// sufficient information to recreate a subscriber's original mask.
type trialPolicy struct {
	Mode      [2]byte
	LTE       [32]byte
	SA, NSA   [64]byte
	HasLegacy bool
	Legacy    [8]byte
}

type trialSnapshot struct {
	// Opaque binding generations from an independent verifier. Not SIM IDs,
	// Android slots, or the NAS primary/secondary indices. A change of either
	// card, mapping, active SIM or modem must invalidate these generations.
	Binding  [2]uint64
	LTE, NR  []int
	Profiles [2]trialPolicy
}

func successfulGET(fields map[byte][]byte) bool {
	return len(fields[2]) == 4 && u32(fields[2]) == 0
}

// Both the one-shot consistency probe and the simulator compare the same
// complete policy shape. A transport may reuse its buffers after this call.
func capturePolicy(fields map[byte][]byte) (trialPolicy, error) {
	l, sa, nsa, err := readPolicy(fields)
	if !successfulGET(fields) || err != nil || !l || !sa || !nsa || len(fields[0x11]) != 2 || len(fields[0x23]) != 32 {
		return trialPolicy{}, errTrialUnsafe
	}
	var p trialPolicy
	copy(p.Mode[:], fields[0x11])
	copy(p.LTE[:], fields[0x23])
	copy(p.SA[:], fields[0x2c])
	copy(p.NSA[:], fields[0x2d])
	if legacy, present := fields[0x15]; present {
		p.HasLegacy = true
		copy(p.Legacy[:], legacy)
	}
	return p, nil
}

// Capture only fields needed for comparison from validated GET responses.
// The same complete shape is required on both subscriptions. Older or partial
// observations are still useful to PreviewBands but cannot back a trial.
func captureBands(hardware map[byte][]byte, policies [2]map[byte][]byte, binding [2]uint64) (trialSnapshot, error) {
	lte, nr, err := readHardware(hardware)
	if err != nil || !successfulGET(hardware) || len(hardware[0x12]) == 0 || len(lte) == 0 || len(nr) == 0 {
		return trialSnapshot{}, errTrialUnsafe
	}
	s := trialSnapshot{Binding: binding, LTE: lte, NR: nr}
	for i, fields := range policies {
		s.Profiles[i], err = capturePolicy(fields)
		if err != nil {
			return trialSnapshot{}, err
		}
	}
	if _, err := s.report(); err != nil {
		return trialSnapshot{}, err
	}
	return s, nil
}

// Keep the evidence independent of any scratch slices reused by a simulator.
func (s trialSnapshot) clone() trialSnapshot {
	s.LTE = slices.Clone(s.LTE)
	s.NR = slices.Clone(s.NR)
	return s
}

func (s trialSnapshot) same(other trialSnapshot) bool {
	return s.Binding == other.Binding && s.Profiles == other.Profiles &&
		slices.Equal(s.LTE, other.LTE) && slices.Equal(s.NR, other.NR)
}

func (s trialSnapshot) report() (DualReport, error) {
	r := DualReport{Report: Report{Hardware: Observed, Policy: Unavailable, LTE: s.LTE, NR: s.NR}}
	if s.Binding[0] == 0 || s.Binding[1] == 0 || s.Binding[0] == s.Binding[1] ||
		!r.Report.Valid() || len(s.LTE) == 0 || len(s.NR) == 0 {
		return DualReport{}, errTrialUnsafe
	}
	for i, p := range s.Profiles {
		c := unknownClient(Observed)
		c.readPreferences(map[byte][]byte{0x11: p.Mode[:], 0x23: p.LTE[:], 0x2c: p.SA[:], 0x2d: p.NSA[:]}, r.Report)
		if c.Mode == "unknown" || c.LTE == nil || c.SA == nil || c.NSA == nil || (!p.HasLegacy && p.Legacy != [8]byte{}) {
			return DualReport{}, errTrialUnsafe
		}
		r.Clients[i] = c
	}
	return r, nil
}

// Persist only the baseline and intent. Recompute the exact trial frame on
// recovery so a different mask cannot be mistaken for our change.
type bandIntent struct {
	Original trialSnapshot
	Client   int
	Family   string
	Keep     []int
}

func (b bandIntent) target() (trialSnapshot, error) {
	return b.simulatedTarget(false)
}

// Mirroring is an explicit simulator contract, never inferred from stable or
// equal GETs. Recompute it at recovery using the current simulator's contract.
func (b bandIntent) simulatedTarget(mirrorsLegacy bool) (trialSnapshot, error) {
	s := b.Original
	r, err := s.report()
	if err != nil {
		return trialSnapshot{}, err
	}
	p, err := PreviewBands(r, b.Client, b.Family, b.Keep)
	if err != nil {
		return trialSnapshot{}, err
	}
	if len(p.Removed) == 0 {
		return trialSnapshot{}, ErrBandSelection
	}
	profile := &s.Profiles[b.Client]
	switch b.Family {
	case "lte":
		if profile.HasLegacy {
			if !mirrorsLegacy {
				return trialSnapshot{}, errTrialUnsafe
			}
			for _, q := range s.Profiles {
				if q.HasLegacy {
					n, different := compareLTE(s.LTE, q.Legacy[:], q.LTE[:])
					if n == 0 || different != 0 {
						return trialSnapshot{}, errTrialUnsafe
					}
				}
			}
		}
	case "sa", "nsa":
	default:
		return trialSnapshot{}, ErrBandSelection
	}
	narrowProfile(profile, b.Family, p.Removed)
	return s, nil
}

func narrowProfile(profile *trialPolicy, family string, removed []int) {
	var mask []byte
	switch family {
	case "lte":
		mask = profile.LTE[:]
	case "sa":
		mask = profile.SA[:]
	case "nsa":
		mask = profile.NSA[:]
	default:
		return
	}
	// Clear only known hardware bands. Preserve reserved bits even within
	// a modified byte, all other technology masks and the other subscription.
	for _, band := range removed {
		i, bit := (band-1)/8, byte(1<<uint((band-1)%8))
		mask[i] &^= bit
		if family == "lte" && profile.HasLegacy && legacyLTEBand(band) {
			// Expected readback only. No legacy SET is sent.
			profile.Legacy[i] &^= bit
		}
	}
}
