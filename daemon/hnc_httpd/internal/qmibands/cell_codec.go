// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"encoding/binary"
	"fmt"
	"math/bits"
)

// Vendor NAS layouts, outside libqmi's public NAS schema. References:
// btsearch/bunnylock 016d3404, Qualcomm.kt (including 32-bit LTE GET)
// and mazemingw/oplus-network-helper de55f61f, nh-qmi.c. Layouts alone
// confer no authority to write, infer persistence, or clear a foreign lock.
const (
	getLTEFullLock uint16 = 0x015a
	setLTELock     uint16 = 0x00d8
	setNRLock      uint16 = 0x010e
)

// One explicit target on one already-bound client. LTE uses a DL EARFCN
// with a PCI. NR needs the SSB NR-ARFCN and SCS, with optional PCI.
// Neither identifies a globally unique cell. Keep values out of logs.
type cellGoal struct {
	RAT                     string `json:"-"`
	Band, Channel, PCI, SCS int    `json:"-"`
}

func (cellGoal) Format(s fmt.State, verb rune) { fmt.Fprint(s, "[radio target]") }

func (g cellGoal) valid() bool {
	switch g.RAT {
	case "lte":
		t, status := NewTarget("LTE", g.Band, g.Channel)
		if status != Observed || g.SCS != -1 {
			return false
		}
		_, status = t.WithPCI(g.PCI)
		return status == Observed
	case "nr":
		return g.PCI >= -1 && g.PCI <= 1007 && validSSB(g.Band, g.Channel, g.SCS)
	}
	return false
}

// encode returns a fixed NAS message ID and just its TLVs. A clear applies
// to the whole RAT on that client. The caller must have observed an empty
// baseline and verified ownership of the exact target before clearing it.
func (g cellGoal) encode(clear bool) (uint16, []byte, error) {
	if !g.valid() {
		return 0, nil, errMalformed
	}
	if clear {
		if g.RAT == "lte" {
			return cellClear(getLTEFullLock)
		}
		return cellClear(getNRLock)
	}
	le := binary.LittleEndian
	if g.RAT == "lte" {
		// TLV 1 is a counted list, TLV 0x10 requests immediate effect.
		list := le.AppendUint16([]byte{1, 7, 0, 1}, uint16(g.PCI))
		list = le.AppendUint32(list, uint32(g.Channel))
		return setLTELock, append(list, 0x10, 1, 0, 1), nil
	}
	// NR TLV 1 selects the operation. Each operation has its own layout.
	if g.PCI == -1 {
		// Frequency-only carries no band mask. Validate the declared
		// SSB band on input without claiming a band was locked.
		p := []byte{1, 4, 0, 1, 0, 0, 0, 0x11, 9, 0, 1}
		p = le.AppendUint32(p, uint32(g.Channel))
		return setNRLock, le.AppendUint32(p, uint32(g.SCS)), nil
	}
	p := []byte{1, 4, 0, 0, 0, 0, 0, 0x10, 74, 0}
	p = le.AppendUint16(p, uint16(g.PCI))
	p = le.AppendUint32(p, uint32(g.SCS))
	p = le.AppendUint32(p, uint32(g.Channel))
	var mask [64]byte
	mask[(g.Band-1)/8] = 1 << ((g.Band - 1) % 8)
	return setNRLock, append(p, mask[:]...), nil
}

// cellClear only constructs the fixed RAT-specific reset. Only call it
// after matching a fresh single-policy key for the original subscription.
func cellClear(get uint16) (uint16, []byte, error) {
	switch get {
	case getLTELock, getLTEFullLock:
		return setLTELock, []byte{1, 1, 0, 0, 0x10, 1, 0, 1}, nil
	case getNRLock:
		return setNRLock, []byte{1, 4, 0, 2, 0, 0, 0}, nil
	}
	return 0, nil, errMalformed
}

// compare needs a fresh, independently framed GET. "empty" means the
// queried list is explicitly empty. "target" only describes the policy
// fields, never actual reception, service or the identity of a station.
func (g cellGoal) compare(msg uint16, fields map[byte][]byte) string {
	if !g.valid() || (g.RAT == "lte" && msg != getLTELock && msg != getLTEFullLock) ||
		(g.RAT == "nr" && msg != getNRLock) || (msg == getLTELock && g.Channel > 65535) {
		return "unknown"
	}
	got, state := decodeCellPolicy(msg, fields)
	if state != "single" {
		return state
	}
	if g.RAT == "nr" && g.PCI == -1 {
		g.Band = 0 // the frequency-only policy does not select a band
	}
	if got == g {
		return "target"
	}
	return "other"
}

// Only a single, unambiguous policy can be fingerprinted or verified.
// Multi-target or unfamiliar replies can never authorize clearing.
func decodeCellPolicy(msg uint16, fields map[byte][]byte) (cellGoal, string) {
	p := fields[0x10]
	if !successfulGET(fields) || len(p) == 0 {
		return cellGoal{}, "unknown"
	}
	if (msg == getLTELock || msg == getLTEFullLock) && len(fields) == 2 {
		return decodeLTEList(msg, p)
	}
	if msg != getNRLock || len(p) != 4 {
		return cellGoal{}, "unknown"
	}
	// GET reports the type in 0x10 and optional targets in 0x11..0x14.
	// Reject extra fields and unfamiliar layouts, including an ACK alone.
	switch u32(p) {
	case 0:
		v := fields[0x11]
		if len(fields) == 3 && len(v) == 74 {
			got := cellGoal{RAT: "nr", Band: singleNRBand(v[10:]), Channel: u32(v[6:]), PCI: u16(v), SCS: u32(v[2:])}
			if got.valid() {
				return got, "single"
			}
		}
	case 1:
		v := fields[0x12]
		if len(fields) != 3 || len(v) == 0 || v[0] == 0 || v[0] > 16 || len(v) != 1+8*int(v[0]) {
			break
		}
		for row := v[1:]; len(row) > 0; row = row[8:] {
			channel, scs := u32(row), u32(row[4:])
			if !knownSSB(channel, scs) {
				return cellGoal{}, "unknown"
			}
			if v[0] == 1 {
				return cellGoal{RAT: "nr", Channel: channel, PCI: -1, SCS: scs}, "single"
			}
		}
		return cellGoal{}, "other"
	case 2:
		if len(fields) == 2 {
			return cellGoal{}, "empty"
		}
	case 3:
		if len(fields) == 3 && multiPCIList(fields[0x13]) {
			return cellGoal{}, "other"
		}
	case 4:
		// External gNB list. Recognize its shape only. Do not read IDs.
		v := fields[0x14]
		if len(fields) == 3 && len(v) > 0 && v[0] > 0 && v[0] <= 32 {
			n := 1 + 8*int(v[0])
			if len(v) == n || len(v) == n+1 && v[n] >= 22 && v[n] <= 32 {
				return cellGoal{}, "other"
			}
		}
	}
	return cellGoal{}, "unknown"
}

func decodeLTEList(msg uint16, p []byte) (cellGoal, string) {
	width := 6
	if msg == getLTELock {
		width = 4
	}
	count := int(p[0])
	if count > 60 || len(p) != 1+count*width {
		return cellGoal{}, "unknown"
	}
	if count == 0 {
		return cellGoal{}, "empty"
	}
	for v := p[1:]; len(v) > 0; v = v[width:] {
		pci, channel := u16(v), u16(v[2:])
		if width == 6 {
			channel = u32(v[2:])
		}
		got := cellGoal{RAT: "lte", Channel: channel, PCI: pci, SCS: -1}
		// LTE DL ranges are disjoint. D7 aliasing on modems with high
		// bands is separately excluded when generating the intent key.
		for band, r := range lteDL {
			if channel >= r.first && channel <= r.last {
				got.Band = band
				break
			}
		}
		if !got.valid() {
			return cellGoal{}, "unknown"
		}
		if count == 1 {
			return got, "single"
		}
	}
	return cellGoal{}, "other"
}

// Accept only the documented counted groups of PCI list, SCS mask,
// ARFCN and 64-byte band mask. Never interpret type 3 as type 0.
func multiPCIList(v []byte) bool {
	if len(v) == 0 || v[0] == 0 {
		return false
	}
	n := int(v[0])
	v = v[1:]
	for range n {
		if len(v) == 0 || v[0] == 0 || v[0] > 8 {
			return false
		}
		size := 1 + int(v[0])*2
		if len(v) < size+70 {
			return false
		}
		for i := 1; i < size; i += 2 {
			if u16(v[i:]) > 1007 {
				return false
			}
		}
		v = v[size:]
		mask, channel, band := u16(v), u32(v[2:]), singleNRBand(v[6:70])
		if mask == 0 {
			return false
		}
		for ; mask != 0; mask &= mask - 1 {
			if !validSSB(band, channel, bits.TrailingZeros16(uint16(mask))) {
				return false
			}
		}
		v = v[70:]
	}
	return len(v) == 0
}

// A multi-band or empty selection cannot prove our single-band PCI policy.
func singleNRBand(mask []byte) int {
	band := 0
	for i, b := range mask {
		if b != 0 {
			if band != 0 || bits.OnesCount8(b) != 1 {
				return 0
			}
			band = i*8 + bits.TrailingZeros8(b) + 1
		}
	}
	return band
}
