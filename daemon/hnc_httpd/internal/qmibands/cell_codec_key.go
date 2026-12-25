// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
)

// ErrLTEReadback indicates that a 16-bit lock reader cannot uniquely
// verify the requested EARFCN on this hardware.
var ErrLTEReadback = errors.New("cannot verify LTE EARFCN using 16-bit readback")

// cellPolicyKey is a private equality check for recovery, never a credential
// or a UI value. The journal need not contain a PCI or a channel number.
// Hash the LE GET ID and all accepted response TLVs in ascending order.
// Never derive ownership from an ACK, an empty list, or a multi-target lock.
func cellPolicyKey(msg uint16, fields map[byte][]byte) string {
	_, state := decodeCellPolicy(msg, fields)
	if state != "single" {
		return state
	}
	le := binary.LittleEndian
	buf := le.AppendUint16(make([]byte, 0, 96), msg)
	for _, tag := range [...]byte{2, 0x10, 0x11, 0x12} {
		if data, present := fields[tag]; present {
			buf = le.AppendUint16(append(buf, tag), uint16(len(data)))
			buf = append(buf, data...)
		}
	}
	sum := sha256.Sum256(buf)
	clear(buf)
	return hex.EncodeToString(sum[:])
}

// expectedKey describes the exact GET layout independently of SET. The
// caller must check that the RAT, band and GET are supported by this modem.
// A D7 result also requires an unambiguous extended DMS hardware list.
func (g cellGoal) expectedKey(get uint16, hwLTE []int) (string, error) {
	if !g.valid() {
		return "", errMalformed
	}
	le := binary.LittleEndian
	f := map[byte][]byte{2: {0, 0, 0, 0}}
	switch {
	case g.RAT == "lte" && (get == getLTELock || get == getLTEFullLock):
		v := make([]byte, 7)
		v[0] = 1
		le.PutUint16(v[1:], uint16(g.PCI))
		le.PutUint32(v[3:], uint32(g.Channel))
		if get == getLTELock {
			if !g.d7Unambiguous(hwLTE) {
				return "", ErrLTEReadback
			}
			v = v[:5]
		}
		f[0x10] = v
	case g.RAT == "nr" && get == getNRLock && g.PCI == -1:
		v := make([]byte, 9)
		v[0] = 1
		le.PutUint32(v[1:], uint32(g.Channel))
		le.PutUint32(v[5:], uint32(g.SCS))
		f[0x10], f[0x12] = []byte{1, 0, 0, 0}, v
	case g.RAT == "nr" && get == getNRLock:
		v := make([]byte, 74)
		le.PutUint16(v, uint16(g.PCI))
		le.PutUint32(v[2:], uint32(g.SCS))
		le.PutUint32(v[6:], uint32(g.Channel))
		v[10+(g.Band-1)/8] = 1 << ((g.Band - 1) % 8)
		f[0x10], f[0x11] = []byte{0, 0, 0, 0}, v
	default:
		return "", errMalformed
	}
	if g.compare(get, f) != "target" {
		return "", errMalformed
	}
	return cellPolicyKey(get, f), nil
}

// A modem may report a high EARFCN modulo 2^16. Check every advertised
// range, including disabled bands, before accepting a 16-bit readback.
func (g cellGoal) d7Unambiguous(hwLTE []int) bool {
	if g.Channel > 65535 || !ordered(hwLTE, 256) || !slices.Contains(hwLTE, g.Band) {
		return false
	}
	for _, band := range hwLTE {
		if band < 65 {
			continue
		}
		r, ok := lteDL[band]
		if !ok {
			return false
		}
		for alias := g.Channel + 65536; alias <= r.last; alias += 65536 {
			if alias >= r.first {
				return false
			}
		}
	}
	return true
}
