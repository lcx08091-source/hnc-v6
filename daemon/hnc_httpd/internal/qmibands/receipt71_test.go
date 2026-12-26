// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"bytes"
	"encoding/json/v2"
	"strings"
	"testing"
)

// Real transaction matching and decoder, synthetic QRTR frames. Only
// a pure success with no other field may be reported as receipt-only.
func TestNRReceipt71BoundRead(t *testing.T) {
	for _, tc := range []struct {
		name, body, key string
		ack, bad        bool
	}{
		{"receipt", "", "unknown", true, false},
		{"typeNone", "10040002000000", "empty", false, false},
		{"emptyPlusData", "1004000200000012010000", "unknown", false, false},
		{"missingType", "12090001209d090001000000", "unknown", false, false},
		{"shortType", "1002000000", "unknown", false, false},
		{"foreignType", "100400ffffffff", "unknown", false, false},
		{"multiple", "10040001000000121100024ec8070001000000209d090001000000", "other", false, false},
		{"extraOpaqueField", "ff0000", "unknown", false, false},
		{"duplicateResult", "02040000000000", "", false, true},
		{"truncated", "10040000", "", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := dualScripts(t, false)[3]
			// boundPolicy reads LTE, then NR.
			mock.sendQ[3], mock.sendQ[4] = mock.sendQ[4], mock.sendQ[3]
			mock.recvQ[4], mock.recvQ[5] = mock.recvQ[5], reply(t, "0f01", tc.body).recvQ[2]
			var s ControlSnapshot
			s.NRAckOnly[0] = true // reusing a snapshot must not preserve stale evidence
			err := s.boundPolicy(t.Context(), mock, dmsAddr, nasAddr, 0, func(id uint16) bool { return true })
			if (err != nil) != tc.bad || s.NRKeys[0] != tc.key || s.NRAckOnly[0] != tc.ack || len(mock.sendQ)+len(mock.recvQ) != 0 {
				t.Fatalf("bound reply classification mismatch, err=%v", err)
			}
		})
	}
	for _, m := range []map[byte][]byte{nil, {}, {2: {0, 0, 0}}, {2: {0, 0, 1, 0}}, {2: {1, 0, 0, 0}}, {2: {0, 0, 0, 0}, 0x10: nil}} {
		if receiptOnly71(m) {
			t.Fatal("nonreceipt admitted")
		}
	}
}

// Wire vectors independent of encode(). The first trial has PCI omitted,
// the second targets PCI 0 (a valid identity, distinct from omission).
func TestNRReceipt71RoundTrip(t *testing.T) {
	for _, tc := range []struct {
		family   string
		pci      int
		set, get string
	}{
		{"nr_channel", -1, "0104000100000011090001209d090001000000", "1004000100000012090001209d090001000000"},
		{"nr_pci", 0, "01040000000000104a00000001000000209d0900" + strings.Repeat("00", 9) + "20" + strings.Repeat("00", 54), "10040000000000114a00000001000000209d0900" + strings.Repeat("00", 9) + "20" + strings.Repeat("00", 54)},
	} {
		t.Run(tc.family, func(t *testing.T) {
			const client = 2
			base := controlFixture(t)
			base.NRAckOnly = [2]bool{true, true}
			target := &CellInput{78, 630048, tc.pci, 1}
			if o, ok := base.Options(client); !ok || o.NRState != "unknown" || o.NRCell {
				t.Fatal("ACK became a general NR write grant")
			}
			if _, err := base.Plan(client, tc.family, nil, target); err == nil {
				t.Fatal("normal path accepted an ACK")
			}
			if _, err := base.PlanNR71(client, tc.family, target, false); err == nil {
				t.Fatal("ACK without consent")
			}
			p, err := base.PlanNR71(client, tc.family, target, true)
			if err != nil || !p.AckTrial71 || !p.Valid() || !p.Original(base) || p.Applied(base) || p.CanRestore(base) {
				t.Fatal("receipt opt-in failed", err)
			}
			j := ControlJob{Op: "apply", Plan: &p, Target: target}
			if _, _, err := j.write(); err == nil {
				t.Fatal("receipt-only apply authorized without an observed source")
			}
			j.Source74, j.Basis74 = &CellInput{78, 630048, 0, 1}, "split"
			id, b, err := j.write()
			if err != nil || id != 0x10e || !bytes.Equal(b, wire(tc.set)) {
				t.Fatal("incorrect SET")
			}
			raw, err := json.Marshal(p)
			if err != nil || bytes.Contains(raw, []byte("Channel")) || bytes.Contains(raw, []byte("PCI")) || bytes.Contains(raw, []byte("630048")) {
				t.Fatal("raw target in saved plan")
			}
			var saved ControlPlan
			if json.Unmarshal(raw, &saved, json.RejectUnknownMembers(true)) != nil || !saved.Valid() || !saved.AckTrial71 || !saved.Original(base) {
				t.Fatal("re-entry")
			}
			noConsent := saved
			noConsent.AckTrial71 = false
			if noConsent.Valid() {
				t.Fatal("missing consent accepted on re-entry")
			}
			get, err := response(wire(reply(t, "0f01", tc.get).recvQ[2].data), 0x10f, 1)
			if err != nil {
				t.Fatal("GET fixture", err)
			}
			actual := base
			actual.NRAckOnly[1] = false
			actual.NRKeys[1] = cellPolicyKey(0x10f, get)
			undo := ControlJob{Op: "restore", Plan: &saved}
			if !saved.Applied(actual) || saved.Original(actual) || !undo.Restorable(actual) {
				t.Fatal("exact fresh GET did not match the intent")
			}
			id, b, err = undo.write()
			if err != nil || id != 0x10e || !bytes.Equal(b, wire("01040002000000")) {
				t.Fatal("incorrect CLEAR")
			}
			// Safety requires a fresh target match, even after a successful SET.
			for _, key := range []string{"unknown", "empty", "other", strings.Repeat("d", 64)} {
				foreign := actual
				foreign.NRKeys[1] = key
				if saved.Applied(foreign) || saved.Original(foreign) || undo.Restorable(foreign) {
					t.Fatal("foreign or indeterminate response authorized action")
				}
			}
			if undo.Restorable(base) {
				t.Fatal("ACK by itself authorized CLEAR")
			}
			peer := actual
			peer.NRAckOnly[0] = false
			if saved.Applied(peer) {
				t.Fatal("peer silently changed")
			}
			sameClient := actual
			sameClient.NRAckOnly[1] = true
			if sameClient.Valid() || undo.Restorable(sameClient) {
				t.Fatal("contradictory snapshot")
			}
			altered := *target
			altered.Channel += 96
			j.Plan, j.Target, j.Source74.Channel = &saved, &altered, altered.Channel
			if _, _, err := j.write(); err == nil {
				t.Fatal("substituted valid frequency")
			}
		})
	}
}

func TestNRReceipt71Refusals(t *testing.T) {
	s := controlFixture(t)
	s.NRAckOnly[0] = true
	target := &CellInput{78, 630048, 1007, 1}
	for i, mutate := range []func(*ControlSnapshot){
		func(s *ControlSnapshot) { s.NRAckOnly[0] = false },
		func(s *ControlSnapshot) { s.NRKeys[0] = "empty" },
		func(s *ControlSnapshot) { s.NRKeys[0] = "other" },
		func(s *ControlSnapshot) { s.NRKeys[0] = strings.Repeat("b", 64) },
		func(s *ControlSnapshot) { s.NRWrite = false },
		func(s *ControlSnapshot) { s.UIM[0] = 0 },
		func(s *ControlSnapshot) { s.LTEKeys[0] = "unknown" },
		func(s *ControlSnapshot) { s.LTEKeys[0] = "other" },
		func(s *ControlSnapshot) { s.Profiles[0].Legacy[0] ^= 1 },
		func(s *ControlSnapshot) { s.Profiles[0].Mode[0] = 0x10 },
		func(s *ControlSnapshot) { s.Profiles[0].SA[9] &= ^byte(32) },
	} {
		bad := s
		mutate(&bad)
		if _, err := bad.PlanNR71(1, "nr_pci", target, true); err == nil {
			t.Fatalf("unsafe case %d accepted", i)
		}
	}
	for _, family := range []string{"lte_pci", "nr_channel", "lte", "sa", "nsa", "other"} {
		if _, err := s.PlanNR71(1, family, target, true); err == nil {
			t.Fatal("incorrect scope", family)
		}
	}
	for _, client := range []int{0, 2, 3} {
		if _, err := s.PlanNR71(client, "nr_pci", target, true); err == nil {
			t.Fatal("wrong client accepted", client)
		}
	}
	p, err := s.Plan(1, "lte", []int{66}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.AckTrial71 = true
	if p.Valid() {
		t.Fatal("exception leaked into a different family")
	}
	s.NRAckOnly[0] = false
	s.NRKeys[0] = "empty"
	p, err = s.PlanNR71(1, "nr_pci", target, false)
	if err != nil || p.AckTrial71 || !p.Valid() {
		t.Fatal("explicit empty lost normal semantics")
	}
}

func TestReceiptLegacyPlan(t *testing.T) {
	s := controlFixture(t)
	p, err := s.Plan(1, "sa", []int{78}, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(p)
	if err != nil || bytes.Contains(b, []byte("NRAckOnly")) || bytes.Contains(b, []byte("AckTrial71")) {
		t.Fatal("changed legacy recovery format")
	}
	var saved ControlPlan
	if err := json.Unmarshal(b, &saved, json.RejectUnknownMembers(true)); err != nil || !saved.Valid() || saved.Base.CanTryReceiptNR(1) {
		t.Fatal("unknown legacy status became receipt consent")
	}
	actual, ok := p.desired()
	if !ok {
		t.Fatal("invalid legacy fixture")
	}
	actual.NRAckOnly = [2]bool{true, true}
	if saved.Applied(actual) || !saved.CanRestore(actual) {
		t.Fatal("a more precise lock observation blocked recovery of an unrelated mask")
	}
	for _, client := range []int{0, 1, 2, 3} {
		if s.CanTryReceiptNR(client) || actual.CanTryReceiptNR(client) != (client == 1 || client == 2) {
			t.Fatal("wrong trial availability")
		}
	}
}
