// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

const (
	getSystemInfo    uint16 = 0x004d
	getServingSystem uint16 = 0x0024
)

// ServingCell is transient private pipe data. A measured candidate carries
// the complete serving tuple. An unavailable candidate carries only a fixed
// reason code. Neither authorizes a SET nor establishes lock ownership.
type ServingCell struct {
	Target *CellInput `json:",omitempty"`
	Basis  string     `json:",omitempty"`
	Why    string     `json:",omitempty"`
}

func (ServingCell) Format(s fmt.State, verb rune) { fmt.Fprint(s, "[private radio sample]") }

func (v ServingCell) valid(s ControlSnapshot) bool {
	if v.Target == nil {
		switch v.Why {
		case "radio", "anchor", "domain", "registration", "policy", "status":
			return v.Basis == ""
		}
		return false
	}
	t := *v.Target
	if v.Why != "" || t.PCI < 0 {
		return false
	}
	g := cellGoal{Band: t.Band, Channel: t.Channel, PCI: t.PCI, SCS: t.SCS}
	switch v.Basis {
	case "lte":
		g.RAT = "lte"
		return g.valid() && slices.Contains(s.LTE, t.Band) && slices.Contains(rfLTEClasses[:], t.Band) &&
			(s.LTEFull || g.d7Unambiguous(s.LTE))
	case "split", "sys":
		g.RAT = "nr"
		return g.valid() && slices.Contains(s.NR, t.Band) && slices.Contains(rfNRClasses[:], t.Band) &&
			CheckDownlink("NR", t.Band, t.Channel) == Observed
	}
	return false
}

// Only apply jobs may carry a live source. A manual selection from an
// explicitly empty lock needs no observation. Receipt-only trials always
// require a source, even when the wire target omits PCI.
func (j ControlJob) validSource() bool {
	if j.Plan == nil {
		return false
	}
	if j.Source74 == nil {
		return j.Basis74 == "" && (j.Op != "apply" || !j.Plan.AckTrial71)
	}
	if j.Op != "apply" || j.Target == nil || !(ServingCell{Target: j.Source74, Basis: j.Basis74}).valid(j.Plan.Base) {
		return false
	}
	want := *j.Source74
	switch j.Plan.Family {
	case "lte_pci":
		return j.Basis74 == "lte" && want == *j.Target
	case "nr_channel":
		want.PCI = -1
	case "nr_pci":
	default:
		return false
	}
	return j.Basis74 != "lte" && want == *j.Target
}

func clearFields(f map[byte][]byte) {
	for _, b := range f {
		clear(b)
	}
}

// Call only on the selected socket after the policy and RF list have
// been validated. Other replies may include network and location IDs.
// Consume them here, retaining just the measured tuple or a fixed reason.
func readServing(ctx context.Context, conn transport, n endpoint, q RFQuery, rf map[byte][]byte, registrationSupported bool) (ServingCell, error) {
	cells, err := readBoundGET(ctx, conn, n, getCells)
	if errors.Is(err, errRejected) {
		return ServingCell{Why: "radio"}, nil
	}
	if err != nil {
		return ServingCell{}, err
	}
	defer clearFields(cells)
	var c DualClient
	c.readCells(cells)
	if c.Cells != Observed {
		return ServingCell{Why: "radio"}, nil
	}
	if c.LTEServing {
		return servingLTE(q, rf, cells), nil
	}
	if !c.NRServing {
		return ServingCell{Why: "radio"}, nil
	}
	band := servingBand(rf, 12, u32(cells[0x2e]))
	power := int16(u16(cells[0x2f][18:]))
	if band == 0 || power < -1560 || power > -310 {
		return ServingCell{Why: "radio"}, nil
	}

	sys, err := readBoundGET(ctx, conn, n, getSystemInfo)
	if errors.Is(err, errRejected) {
		return ServingCell{Why: "radio"}, nil
	}
	if err != nil {
		return ServingCell{}, err
	}
	defer clearFields(sys)
	var reg map[byte][]byte
	if registrationSupported {
		// Never let the optional serving-system read consume the entire
		// budget for both route and policy rechecks.
		probe, cancel := context.WithTimeout(ctx, 700*time.Millisecond)
		defer cancel()
		reg, err = readBoundGET(probe, conn, n, getServingSystem)
		if err != nil && !errors.Is(err, errRejected) && !errors.Is(err, context.DeadlineExceeded) {
			return ServingCell{}, err
		}
		defer clearFields(reg)
	}
	return servingNR(q, band, rf, cells, sys, reg), nil
}

// Match exactly one active carrier on the serving channel. decodeRFBands
// already checked the row shape, every class and the DMS hardware lists.
// The legacy 16-bit channel cannot identify an NR carrier.
func servingBand(rf map[byte][]byte, rat byte, channel int) int {
	rows, width := rf[0x11], 7
	name, classes := "NR", rfNRClasses[:]
	if rat == 8 {
		name, classes = "LTE", rfLTEClasses[:]
		if _, extended := rf[0x11]; !extended {
			rows, width = rf[1], 5
		}
	}
	if !successfulGET(rf) || len(rows) < 1 || len(rows) != 1+width*int(rows[0]) {
		return 0
	}
	band := 0
	for row := rows[1:]; len(row) > 0; row = row[width:] {
		if row[0] != rat {
			continue
		}
		ch := u16(row[3:])
		if width == 7 {
			ch = u32(row[3:])
		}
		if ch != channel {
			continue
		}
		class := u16(row[1:])
		if band != 0 || class >= len(classes) || classes[class] == 0 || CheckDownlink(name, classes[class], ch) != Observed {
			return 0
		}
		band = classes[class]
	}
	return band
}

// LTE 0x13 carries the serving PCI, followed by intra-frequency
// measurements. Never substitute a neighbor or a secondary carrier.
// readCells checked the variable-length rows and the 0x27 extension.
func servingLTE(q RFQuery, rf, cells map[byte][]byte) ServingCell {
	intra := cells[0x13]
	ch, pci := lteChannel(intra[10:], cells[0x27]), u16(intra[12:])
	band := servingBand(rf, 8, ch)
	matched := false
	for row := intra[19:]; len(row) > 0; row = row[10:] {
		if u16(row) != pci {
			continue
		}
		power := int16(u16(row[4:]))
		if matched || power < -1400 || power > -440 {
			return ServingCell{Why: "radio"}
		}
		matched = true
	}
	v := ServingCell{Target: &CellInput{Band: band, Channel: ch, PCI: pci, SCS: -1}, Basis: "lte"}
	if !matched || !v.valid(q.Base) {
		return ServingCell{Why: "radio"}
	}
	opts, ok := q.Base.Options(q.Client)
	if !ok || !slices.Contains(opts.LTE, band) || q.Base.Profiles[q.Client-1].Mode[0]&0x10 == 0 {
		return ServingCell{Why: "policy"}
	}
	return v
}

// The NR serving row and extended RF list report a carrier, not a
// measured SSB. Require exact system-info PCI, ARFCN and spacing on the
// sync raster. Never derive spacing or round the observed frequency.
func servingNR(q RFQuery, band int, rf, cells, sys, reg map[byte][]byte) ServingCell {
	row := cells[0x2f]
	if !successfulGET(cells) || len(row) != 22 || len(cells[0x2e]) != 4 ||
		!successfulGET(sys) || len(sys[0x54]) != 2 || len(sys[0x60]) != 4 || len(sys[0x5d]) != 4 {
		return ServingCell{Why: "radio"}
	}
	ch, pci, scs := u32(cells[0x2e]), u16(row[14:]), u32(sys[0x5d])
	if u16(sys[0x54]) != pci || u32(sys[0x60]) != ch ||
		!readbackShapeNR(band, ch, pci, scs) {
		return ServingCell{Why: "radio"}
	}
	if _, anchor := cells[0x13]; anchor || !bytes.Equal(sys[0x14], []byte{0, 0, 0}) {
		return ServingCell{Why: "anchor"}
	}
	// Either RF list can contradict NR-only service, even when the
	// extended list alone is authoritative for channel matching.
	for _, list := range [...]struct {
		tag   byte
		width int
	}{{1, 5}, {0x11, 7}} {
		rows, ok := rf[list.tag]
		if !ok {
			continue
		}
		if len(rows) < 1 || len(rows) != 1+list.width*int(rows[0]) {
			return ServingCell{Why: "radio"}
		}
		for row := rows[1:]; len(row) > 0; row = row[list.width:] {
			switch row[0] {
			case 8:
				return ServingCell{Why: "anchor"}
			case 12:
				class := u16(row[1:])
				if class >= len(rfNRClasses) || rfNRClasses[class] == 0 || !slices.Contains(q.Base.NR, rfNRClasses[class]) {
					return ServingCell{Why: "radio"}
				}
			case 1, 2, 3, 4, 5, 9:
			default:
				return ServingCell{Why: "radio"}
			}
		}
	}
	// NAS Get System Info 0x4b. Check the current PS domain and the
	// explicit not-forbidden flag, not just a packet service capability.
	d := sys[0x4b]
	if len(d) != 29 || d[0] != 1 || d[1] != 2 && d[1] != 3 || d[6] != 1 || d[7] != 0 {
		return ServingCell{Why: "domain"}
	}
	// NAS Get Serving System 0x01. Registered, PS attached, one RAT
	// (NR). Selected network 0 is unclassified and can be used only with
	// the independent PS-domain evidence above. Explicit 3GPP2 is refused.
	b := reg[1]
	if !successfulGET(reg) || len(b) != 6 || b[0] != 1 || b[1] > 2 || b[2] != 1 ||
		b[3] != 0 && b[3] != 2 || b[4] != 1 || b[5] != 12 {
		return ServingCell{Why: "registration"}
	}
	opts, ok := q.Base.Options(q.Client)
	if !ok || opts.LTEState != "empty" || !slices.Contains(opts.SA, band) || q.Base.Profiles[q.Client-1].Mode[0]&0x40 == 0 {
		return ServingCell{Why: "policy"}
	}
	// Preserve the precise GT7 split status as its own basis. Other
	// contradictions, absent statuses and non-preferred paths fail closed.
	var basis string
	switch {
	case bytes.Equal(sys[0x4a], []byte{2, 2, 1}):
		basis = "sys"
	case bytes.Equal(sys[0x4a], []byte{2, 0, 0}):
		basis = "split"
	default:
		return ServingCell{Why: "status"}
	}
	return ServingCell{Target: &CellInput{Band: band, Channel: ch, PCI: pci, SCS: scs}, Basis: basis}
}

// Check the two hypothetical GET layouts locally, without a SET. This
// never assumes the modem accepted a target or that a lock is empty.
func readbackShapeNR(band, ch, pci, scs int) bool {
	g := cellGoal{RAT: "nr", Band: band, Channel: ch, PCI: pci, SCS: scs}
	a, e1 := g.expectedKey(getNRLock, nil)
	g.PCI = -1
	b, e2 := g.expectedKey(getNRLock, nil)
	return e1 == nil && e2 == nil && isKey(a) && isKey(b) && a != b
}
