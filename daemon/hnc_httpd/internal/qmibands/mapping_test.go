// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"encoding/json/v2"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Synthetic replay of the V5.4 sequence. The later V6.4 stable duplicate
// reads alone have neither a temporary phase nor an observed service trace.
func mappingExample() ([3]MappingFrame, time.Time) {
	now := time.Unix(1000, 0)
	on := MappingRAT{Mode: "lte_nr", Service: "nr"}
	off := MappingRAT{Mode: "lte", Service: "lte"}
	original := MappingFrame{
		Binding: "round-secret", ActiveSlot: 1, At: now.Add(-25 * time.Second),
		Slots: [2]MappingRAT{on, on}, Clients: [2]MappingRAT{on, on},
	}
	during, after := original, original
	during.At = now.Add(-10 * time.Second)
	during.Slots[0], during.Clients[0] = off, off
	after.At = now
	return [3]MappingFrame{original, during, after}, now
}

func TestMappingOrder(t *testing.T) {
	for _, peer := range []MappingRAT{{"lte_nr", "nr"}, {"lte_nr", "lte"}, {"lte", "lte"}, {"nr", "nr"}} {
		for _, tc := range []struct{ slot, client, primary int }{
			{1, 0, 1}, {1, 1, 2}, {2, 0, 2}, {2, 1, 1},
		} {
			v, now := mappingExample()
			for i := range v {
				rat := v[i].Slots[0]
				v[i].ActiveSlot = tc.slot
				v[i].Slots[tc.slot-1], v[i].Slots[2-tc.slot] = rat, peer
				v[i].Clients[tc.client], v[i].Clients[1-tc.client] = rat, peer
			}
			if got := InferPrimarySlot(v, true, now); got != tc.primary {
				t.Fatalf("slot %d, client %d, peer %v: got %d", tc.slot, tc.client, peer, got)
			}
		}
	}
}

func TestMappingEvidence(t *testing.T) {
	base, now := mappingExample()
	for i := range base {
		for name, damage := range map[string]func(*MappingFrame){
			"changed SIM pair":       func(f *MappingFrame) { f.Binding = "changed" },
			"active slot changed":    func(f *MappingFrame) { f.ActiveSlot = 2 },
			"unbound client":         func(f *MappingFrame) { f.Clients[0] = MappingRAT{} },
			"peer binding missing":   func(f *MappingFrame) { f.Clients[1] = MappingRAT{} },
			"missing preference":     func(f *MappingFrame) { f.Slots[0].Mode = "" },
			"missing peer":           func(f *MappingFrame) { f.Slots[1] = MappingRAT{} },
			"mixed service":          func(f *MappingFrame) { f.Clients[0].Service = "mixed" },
			"NSA icon":               func(f *MappingFrame) { f.Slots[0].Service = "nr-nsa" },
			"no NAS peer permission": func(f *MappingFrame) { f.Clients[1].Mode = "" },
			"changed peer service":   func(f *MappingFrame) { f.Clients[1].Service = "lte"; f.Slots[1].Service = "lte" },
			"absent time":            func(f *MappingFrame) { f.At = time.Time{} },
		} {
			v := base
			damage(&v[i])
			if got := InferPrimarySlot(v, true, now); got != 0 {
				t.Errorf("%s in phase %d inferred %d", name, i, got)
			}
		}
	}
	if InferPrimarySlot(base, false, now) != 0 {
		t.Fatal("unconfirmed restore")
	}
}

func TestMappingRefusesStaticAndContradictoryEvidence(t *testing.T) {
	base, now := mappingExample()
	for name, damage := range map[string]func(*[3]MappingFrame){
		"two clients switched":          func(v *[3]MappingFrame) { v[1].Clients[1] = v[1].Clients[0] },
		"static peer cache on target":   func(v *[3]MappingFrame) { v[1].Slots[0].Service = "nr" },
		"permission and service differ": func(v *[3]MappingFrame) { v[1].Clients[0].Service = "nr"; v[1].Clients[1].Service = "lte" },
		"only NAS permission changed":   func(v *[3]MappingFrame) { v[1].Clients[0].Service = "nr" },
		"only NAS service changed":      func(v *[3]MappingFrame) { v[1].Clients[0].Mode = "lte_nr" },
		"static readings":               func(v *[3]MappingFrame) { v[1].Slots = v[0].Slots; v[1].Clients = v[0].Clients },
		"no peer evidence": func(v *[3]MappingFrame) {
			for i := range v {
				v[i].Slots[1] = MappingRAT{}
				v[i].Clients[1] = MappingRAT{}
			}
		},
		"impossible peer": func(v *[3]MappingFrame) {
			for i := range v {
				v[i].Slots[1].Mode = "lte"
				v[i].Clients[1].Mode = "lte"
			}
		},
		"peer mismatch": func(v *[3]MappingFrame) {
			for i := range v {
				v[i].Slots[1].Service = "lte"
			}
		},
		"no binding": func(v *[3]MappingFrame) {
			for i := range v {
				v[i].Binding = ""
			}
		},
		"binding conflict": func(v *[3]MappingFrame) {
			for i := range v {
				v[i].Binding = "-"
			}
		},
		"slot outside pair": func(v *[3]MappingFrame) {
			for i := range v {
				v[i].ActiveSlot = 3
			}
		},
		"duplicate phase": func(v *[3]MappingFrame) { v[1].At = v[0].At },
		"out of order":    func(v *[3]MappingFrame) { v[0].At, v[1].At = v[1].At, v[0].At },
		"future result":   func(v *[3]MappingFrame) { v[2].At = now.Add(time.Nanosecond) },
		"expired round":   func(v *[3]MappingFrame) { v[0].At = now.Add(-2*time.Minute - time.Nanosecond) },
	} {
		t.Run(name, func(t *testing.T) {
			v := base
			damage(&v)
			if got := InferPrimarySlot(v, true, now); got != 0 {
				t.Fatalf("invalid evidence inferred %d", got)
			}
		})
	}
	if InferPrimarySlot(base, true, now.Add(15*time.Second)) != 1 || InferPrimarySlot(base, true, now.Add(15*time.Second+time.Nanosecond)) != 0 {
		t.Fatal("post-restore freshness boundary")
	}
}

func TestMappingPrivacy(t *testing.T) {
	v, _ := mappingExample()
	raw, err := json.Marshal(v)
	if err != nil || string(raw) != "[{},{},{}]" {
		t.Fatal("mapping evidence crossed JSON boundary")
	}
	for _, s := range []string{fmt.Sprint(v), fmt.Sprintf("%+v", v), fmt.Sprintf("%#v", v)} {
		if strings.Contains(s, v[0].Binding) {
			t.Fatal("mapping identity in diagnostic")
		}
	}
}
