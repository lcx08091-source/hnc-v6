// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"strings"
	"testing"
)

func TestControlReplacementRequiresDifferentField(t *testing.T) {
	for _, family := range []string{"lte", "sa", "nsa", "nr_pci", "nr_channel", "lte_pci"} {
		t.Run(family, func(t *testing.T) {
			s := controlFixture(t)
			s.NRKeys[0] = "empty"
			s.LTEFull = true
			keep := []int{78}
			var cell *CellInput
			switch family {
			case "lte":
				keep = []int{66}
			case "nr_pci", "nr_channel":
				keep = nil
				cell = &CellInput{Band: 78, Channel: 630048, SCS: 1, PCI: 20}
				if family == "nr_channel" {
					cell.PCI = -1
				}
			case "lte_pci":
				keep = nil
				cell = &CellInput{Band: 3, Channel: 1789, SCS: -1, PCI: 25}
			}
			p, err := s.Plan(1, family, keep, cell)
			if err != nil {
				t.Fatal(err)
			}
			applied, _ := p.desired()
			if p.Replaced(s) || p.Replaced(applied) {
				t.Fatal("owned or original value")
			}
			other := applied
			other.DataRoute = DataRoute{DDS: 2}
			other.NRKeys[1] = strings.Repeat("a", 64)
			other.BandsWrite = false
			if p.Replaced(other) {
				t.Fatal("unrelated field")
			}
			b := &other.Profiles[0]
			switch family {
			case "lte":
				b.LTE[0] ^= 1
			case "sa":
				b.SA[0] ^= 1
			case "nsa":
				b.NSA[0] ^= 1
			case "lte_pci":
				other.LTEKeys[0] = strings.Repeat("c", 64)
			default:
				other.NRKeys[0] = strings.Repeat("c", 64)
			}
			if !p.Replaced(other) {
				t.Fatal("did not recognize distinct policy", other.Valid())
			}
			if p.Key != "" {
				other.NRKeys[0] = "unknown"
				other.LTEKeys[0] = "unknown"
				if p.Replaced(other) {
					t.Fatal("transient loss of readback")
				}
			}
		})
	}
}
