// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"fmt"
	"time"
)

// MappingRAT keeps the observed permission and current service separate.
// Only fill Service for a fresh, unambiguous LTE or NR observation. An
// icon, permitted mode, LTE/NR mixture or absent binding cannot supply it.
type MappingRAT struct {
	Mode    string // lte, nr or lte_nr
	Service string // lte or nr
}

// MappingFrame describes one coherent observation. At is the earliest
// measurement time, not the time of copying a cached result. Binding is a
// transient comparison key for BOTH Android subscriptions in this round,
// independent of their allowed modes. Leave it empty on any identity doubt.
// Slots are in Android order, Clients in verified NAS primary/secondary
// order. Never send these snapshots to the UI or use them as a write token.
type MappingFrame struct {
	At         time.Time     `json:"-"`
	ActiveSlot int           `json:"-"` // 1 or 2
	Binding    string        `json:"-"`
	Slots      [2]MappingRAT `json:"-"`
	Clients    [2]MappingRAT `json:"-"`
}

func (MappingFrame) Format(s fmt.State, _ rune) { fmt.Fprint(s, "[radio mapping]") }

// An LTE+NR peer may stay on LTE for the entire observation.
func (v MappingRAT) consistent() bool {
	return (v.Service == "nr" || v.Service == "lte") &&
		(v.Mode == "lte_nr" || v.Mode == v.Service)
}

// Include time asleep on Android, where monotonic time may pause.
func mappingFresh(at, now time.Time, limit time.Duration) bool {
	age, wall := now.Sub(at), now.Round(0).Sub(at.Round(0))
	return !at.IsZero() && age >= 0 && age <= limit && wall >= 0 && wall <= limit
}

// InferPrimarySlot returns a one-round hint (1 or 2), or 0 if the three
// samples do not uniquely identify the primary NAS client's Android slot.
// restored requires independent confirmation of both original preferences.
// A match authorizes no operation and must not survive the observation.
func InferPrimarySlot(frames [3]MappingFrame, restored bool, now time.Time) int {
	first := frames[0]
	if !restored || first.ActiveSlot < 1 || first.ActiveSlot > 2 ||
		first.Binding == "" || first.Binding == "-" ||
		!mappingFresh(first.At, now, 2*time.Minute) || !mappingFresh(frames[2].At, now, 15*time.Second) {
		return 0
	}

	active := first.ActiveSlot - 1
	peer := first.Slots[1-active]
	if !peer.consistent() {
		return 0
	}
	want := [3]MappingRAT{{"lte_nr", "nr"}, {"lte", "lte"}, {"lte_nr", "nr"}}
	// A single phase may be ambiguous. Require exactly one permutation
	// that agrees with all three paired observations.
	direct, reverse := true, true
	for i, f := range frames {
		if f.ActiveSlot != first.ActiveSlot || f.Binding != first.Binding ||
			f.At.After(now) || (i > 0 && !f.At.After(frames[i-1].At)) ||
			f.Slots[active] != want[i] || f.Slots[1-active] != peer {
			return 0
		}
		direct = direct && f.Clients == f.Slots
		reverse = reverse && f.Clients[0] == f.Slots[1] && f.Clients[1] == f.Slots[0]
	}
	if direct == reverse {
		return 0
	}
	if direct {
		return 1
	}
	return 2
}
