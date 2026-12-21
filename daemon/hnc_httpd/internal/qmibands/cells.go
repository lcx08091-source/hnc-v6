// SPDX-License-Identifier: GPL-3.0-only
package qmibands

// NAS Get Cell Location Info (0x0043). Decode only the service-presence
// flags and the LTE candidate count. No PLMN, tracking area, global cell
// identity, channel, signal value or PCI leaves this function and its helpers.
// An absent LTE list is different from a complete list with zero candidates.
func (c *DualClient) readCells(f map[byte][]byte) {
	c.Cells, c.LTEServing, c.NRServing, c.Neighbors = Invalid, false, false, nil
	intra, hasIntra := f[0x13]
	inter, hasInter := f[0x14]
	extIntra, hasExtIntra := f[0x27]
	extInter, hasExtInter := f[0x28]
	nr, hasNR := f[0x2f]
	channel, hasChannel := f[0x2e]
	if hasNR || hasChannel {
		// The two NR fields describe the serving cell only, never a list.
		if len(nr) != 22 || len(channel) != 4 || !validNR(u32(channel)) || u16(nr[14:]) > 1007 {
			return
		}
	}
	if hasExtIntra && (!hasIntra || len(extIntra) != 4) || hasExtInter && (!hasInter || len(extInter) < 1) {
		return
	}
	if !hasIntra && !hasInter && !hasNR {
		c.Cells = Missing
		return
	}
	if hasIntra || hasInter {
		seen := make(lteSet)
		var serving lteKey
		if hasIntra {
			if len(intra) < 19 || len(intra) != 19+10*int(intra[18]) {
				return
			}
			serving = lteKey{lteChannel(intra[10:], extIntra), u16(intra[12:])}
			if serving.pci > 503 || !seen.add(serving.channel, intra[19:]) {
				return
			}
			// EARFCN and PCI can both be zero. Distinguish this from an
			// unfilled record by requiring a matching valid measurement.
			if serving == (lteKey{}) && !seen[serving] {
				return
			}
		}
		if hasInter && !seen.addInter(inter, extInter) {
			return
		}
		if hasIntra {
			delete(seen, serving)
		}
		count := len(seen)
		c.Neighbors = &count
	}
	c.Cells, c.LTEServing, c.NRServing = Observed, hasIntra, hasNR
}

type lteKey struct{ channel, pci int }
type lteSet map[lteKey]bool

// Prefer the complete 32-bit channel if supplied. Never fall back to a
// truncated channel when an extension or sentinel is invalid.
func lteChannel(legacy, extended []byte) int {
	if extended != nil {
		return u32(extended)
	}
	ch := u16(legacy)
	if ch == 0xffff {
		return -1
	}
	return ch
}

func (seen lteSet) add(channel int, rows []byte) bool {
	if channel < 0 || channel > 262143 {
		return false
	}
	for len(rows) >= 10 {
		k := lteKey{channel, u16(rows)}
		if k.pci > 503 {
			return false
		}
		if k == (lteKey{}) {
			rsrp := int16(u16(rows[4:]))
			if rsrp < -1400 || rsrp > -440 {
				return false
			}
		}
		seen[k] = true
		rows = rows[10:]
	}
	return len(rows) == 0
}

func (seen lteSet) addInter(b, ext []byte) bool {
	if len(b) < 2 {
		return false
	}
	count := int(b[1])
	b = b[2:]
	if ext != nil && (len(ext) != 1+4*count || int(ext[0]) != count) {
		return false
	}
	for i := range count {
		if len(b) < 6 {
			return false
		}
		var extended []byte
		if ext != nil {
			extended = ext[1+4*i : 5+4*i]
		}
		n := 6 + 10*int(b[5])
		if len(b) < n || !seen.add(lteChannel(b, extended), b[6:n]) {
			return false
		}
		b = b[n:]
	}
	return len(b) == 0
}
