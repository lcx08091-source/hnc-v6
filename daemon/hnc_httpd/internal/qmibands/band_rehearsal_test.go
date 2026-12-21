// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"slices"
	"testing"
)

// Offline acceptance model only. The original V5.4 report supplied counts and
// band names, not original masks, a stable SIM binding or write permissions.
// No transport, setter message, storage, Android service or real identifier
// exists in this model. In particular, Pending survives simulated loss of a
// session by copying the record. No device persistence is tested.
type rehearsalProfile struct {
	mode    [2]byte
	lte     [32]byte
	sa, nsa [64]byte
}

type rehearsalFrame struct {
	hardware [2]string // immutable synthetic DMS values, including length
	binding  [2]uint8  // synthetic generation tags only, zero means no proof
	profiles [2]rehearsalProfile
}

func fixtureGT7() rehearsalFrame {
	f := rehearsalFrame{
		hardware: [2]string{string(wire("1000010003000400050008001200130014001a001c00220026002700280029004200")), string(wire("0c00010003000500080014001c0026002800290042004d004e00"))},
		binding:  [2]uint8{7, 9},
	}
	for i := range f.profiles {
		p := &f.profiles[i]
		p.mode = [2]byte{0x50, 0}
		copy(p.lte[:], wire("9d000e0ae201000002"))
		nr := wire([]string{"95000808a00100000230", "95000008000100000030"}[i])
		copy(p.sa[:], nr)
		copy(p.nsa[:], nr)
		// Deliberately different bits outside the DMS hardware lists. Human
		// summaries alone cannot restore these or tell if they were overwritten.
		p.lte[31] = byte(1 + i)
		p.sa[5] |= 0x80 // reserved bit in the very byte used for the trial
		p.sa[63] = byte(5 + i)
		p.nsa[63] = byte(11 + i)
	}
	return f
}

// Only the decoding path is shared with the real worker. A later authorized
// adapter can check the same before/during/after invariants in memory.
func (f rehearsalFrame) decode() ([2]DualClient, bool) {
	var out [2]DualClient
	lte, nr, e := readHardware(map[byte][]byte{0x12: []byte(f.hardware[0]), 0x13: []byte(f.hardware[1])})
	if e != nil {
		return out, false
	}
	for i, p := range f.profiles {
		fields := map[byte][]byte{0x11: p.mode[:], 0x23: p.lte[:], 0x2c: p.sa[:], 0x2d: p.nsa[:]}
		l, s, n, e := readPolicy(fields)
		if e != nil || !l || !s || !n {
			return out, false
		}
		c := unknownClient(Observed)
		c.readPreferences(fields, Report{LTE: lte, NR: nr})
		if c.Mode == "unknown" || c.LTE == nil || c.SA == nil || c.NSA == nil {
			return out, false
		}
		out[i] = c
	}
	return out, true
}

func TestBandRehearsalGT7(t *testing.T) {
	base := fixtureGT7()
	lte, nr, e := readHardware(map[byte][]byte{0x12: []byte(base.hardware[0]), 0x13: []byte(base.hardware[1])})
	if e != nil || len(lte) != 16 || len(nr) != 12 {
		t.Fatal("fixture hardware count changed")
	}
	got, ok := base.decode()
	if !ok {
		t.Fatal("synthetic profiles not comparable")
	}
	for i, c := range got {
		missing := []int{}
		if i == 1 {
			missing = []int{20, 38, 40, 66}
		}
		if c.Mode != "lte_nr" || len(c.LTE.Missing) != 0 || !slices.Equal(c.SA.Missing, missing) || !slices.Equal(c.NSA.Missing, missing) {
			t.Fatal("wrong baseline bands for modem subscription", i)
		}
	}
	// Probe both synthetic subscriptions independently. The oracle uses an
	// absolute test vector rather than the same bit arithmetic as the reader.
	for i := range base.profiles {
		record := rehearsalBackup{base, i}
		probe, ok := record.expected()
		if !ok {
			t.Fatal("no comparable test profile")
		}
		expected := base
		expected.profiles[i].sa[5] = 0x80
		if probe != expected {
			t.Fatal("unrelated bytes changed")
		}
		clients, ok := probe.decode()
		if !ok || !slices.Equal(clients[i].SA.Missing, [][]int{{41}, {20, 38, 40, 41, 66}}[i]) ||
			!slices.Equal(clients[i].NSA.Missing, got[i].NSA.Missing) {
			t.Fatal("wrong band change")
		}
	}
}

// The only retained model state on restart is the original frame and intent.
// The synthetic change touches one SA band and keeps all unrelated bytes.
type rehearsalBackup struct {
	original rehearsalFrame
	index    int
}

func (b rehearsalBackup) expected() (rehearsalFrame, bool) {
	f := b.original
	if b.index < 0 || b.index >= len(f.profiles) || f.binding[0] == 0 || f.binding[1] == 0 || f.binding[0] == f.binding[1] {
		return f, false
	}
	_, nr, err := readHardware(map[byte][]byte{0x13: []byte(f.hardware[1])})
	if err != nil || !slices.Contains(nr, 41) {
		return f, false
	}
	if _, ok := f.decode(); !ok {
		return f, false
	}
	// n41 is selected in both original synthetic NR profiles.
	target := &f.profiles[b.index].sa
	if target[5]&1 == 0 {
		return f, false
	}
	target[5] &^= 1
	_, ok := f.decode()
	return f, ok
}

type bandBench struct {
	current  rehearsalFrame
	pending  *rehearsalBackup
	requests int
	restores int
}

// The outcome and actual observed state are independent inputs to the model.
type labOutcome int

const (
	labApplied labOutcome = iota
	labAckOnly
	labLate
	labRefused
)

func (m *bandBench) issue(b rehearsalBackup, outcome labOutcome) bool {
	next, ok := b.expected()
	if !ok || m.pending != nil || m.current != b.original {
		return false
	}
	m.pending = &b
	m.requests++
	if outcome == labApplied {
		m.current = next
	}
	return outcome != labLate && outcome != labRefused && m.current == next
}

// Only an exact observed trial frame qualifies for a modeled reversal.
// Otherwise keep evidence. An old value alone cannot rule out a late write.
func (m *bandBench) reverse(outcome labOutcome) {
	if m.pending == nil {
		return
	}
	probe, ok := m.pending.expected()
	if !ok || m.current != probe {
		return
	}
	m.restores++
	if outcome == labApplied {
		m.current = m.pending.original
	}
}

// A completed operation and two matching full reads are separate conditions.
func (m *bandBench) confirm(settled bool, first, second rehearsalFrame) bool {
	if m.pending == nil || !settled || first != m.pending.original || second != m.pending.original {
		return false
	}
	m.pending = nil
	return true
}

func TestBandRehearsalFaults(t *testing.T) {
	base := fixtureGT7()
	record := rehearsalBackup{base, 1}
	probe, _ := record.expected()
	for _, change := range []func(*rehearsalFrame){
		func(f *rehearsalFrame) { f.binding = [2]uint8{9, 7} },
		func(f *rehearsalFrame) { f.binding[1] = 0 },
		func(f *rehearsalFrame) { f.hardware[0] = "" },
		func(f *rehearsalFrame) { f.profiles[0].sa[63] ^= 1 },
		func(f *rehearsalFrame) { f.profiles[1].mode[0] = 0x10 },
		func(f *rehearsalFrame) { f.profiles[1].nsa[63] ^= 2 },
		func(f *rehearsalFrame) { f.profiles[1].sa[63] ^= 4 },
	} {
		m := bandBench{current: base}
		change(&m.current)
		if m.issue(record, labApplied) || m.requests != 0 || m.pending != nil {
			t.Fatal("issued on changed baseline")
		}
		m.current, m.pending = probe, &record
		change(&m.current)
		external := m.current
		m.reverse(labApplied)
		if m.restores != 0 || m.current != external || m.pending == nil {
			t.Fatal("overwrote a different card or external change")
		}
	}
	t.Run("incomplete_evidence", func(t *testing.T) {
		for _, makeUnsafe := range []func(*rehearsalBackup){
			func(b *rehearsalBackup) { b.index = 2 },
			func(b *rehearsalBackup) { b.original.binding[0] = 0 },
			func(b *rehearsalBackup) { b.original.binding[0] = b.original.binding[1] },
			func(b *rehearsalBackup) { b.original.hardware[1] = b.original.hardware[1][:6] },
			func(b *rehearsalBackup) { b.original.profiles[0].nsa = [64]byte{} },
			func(b *rehearsalBackup) { b.original.profiles[1].sa = [64]byte{5: 1} },
		} {
			bad := record
			makeUnsafe(&bad)
			m := bandBench{current: bad.original}
			if m.issue(bad, labApplied) || m.requests != 0 || m.pending != nil {
				t.Fatal("incomplete or unsafe trial accepted")
			}
		}
	})
	t.Run("ack_without_effect", func(t *testing.T) {
		m := bandBench{current: base}
		if m.issue(record, labAckOnly) || m.requests != 1 || m.current != base {
			t.Fatal("trusted a receipt")
		}
		m.reverse(labApplied)
		if m.restores != 0 || m.confirm(false, base, base) || !m.confirm(true, base, base) {
			t.Fatal("spurious restore or early clearance")
		}
	})
	t.Run("late_effect", func(t *testing.T) {
		m := bandBench{current: base}
		if m.issue(record, labLate) || m.confirm(false, base, base) || m.issue(record, labApplied) || m.requests != 1 {
			t.Fatal("uncertain write lost or repeated")
		}
		m.current = probe // synthetic deferred effect
		m.reverse(labApplied)
		if m.restores != 1 || !m.confirm(true, m.current, m.current) {
			t.Fatal("late effect not reconciled")
		}
	})
	t.Run("restart_and_failed_recovery", func(t *testing.T) {
		m := bandBench{current: base}
		if !m.issue(record, labApplied) || m.pending == nil || *m.pending != record {
			t.Fatal("baseline not retained")
		}
		saved := *m.pending
		rebooted := bandBench{current: m.current, pending: &saved}
		for _, outcome := range []labOutcome{labRefused, labAckOnly} {
			rebooted.reverse(outcome)
			if rebooted.confirm(true, rebooted.current, rebooted.current) || rebooted.pending == nil || *rebooted.pending != record {
				t.Fatal("failed recovery lost evidence")
			}
		}
		rebooted.reverse(labApplied)
		if rebooted.current != base || rebooted.confirm(true, probe, base) || rebooted.confirm(true, base, probe) || !rebooted.confirm(true, base, base) || rebooted.pending != nil {
			t.Fatal("recovery not exact")
		}
	})
	t.Run("enable_all_is_not_recovery", func(t *testing.T) {
		m := bandBench{current: probe, pending: &record}
		all := base
		all.profiles[1].sa = base.profiles[0].sa
		hidden := base
		hidden.profiles[1].sa[63] = 0
		if m.confirm(true, all, all) || m.confirm(true, hidden, hidden) || m.pending == nil {
			t.Fatal("lossy restore accepted")
		}
	})
}
