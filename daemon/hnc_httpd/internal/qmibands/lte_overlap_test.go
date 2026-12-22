// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import "testing"

func TestLTEConflictGatesOnlyUnsupportedRead(t *testing.T) {
	for _, tc := range []struct {
		name   string
		bands  []int
		fields map[byte][]byte
	}{
		{"reserved legacy bit", []int{1, 22}, map[byte][]byte{0x15: wire("0100200000000000")}},
		{"legacy cannot cover B46", []int{1, 46}, map[byte][]byte{0x15: wire("0100000000000000")}},
		{"contradictory LTE", []int{1, 3}, map[byte][]byte{0x15: wire("0100000000000000"), 0x23: append([]byte{5}, make([]byte, 31)...)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := unknownClient(Observed)
			tc.fields[0x2c] = append([]byte{1}, make([]byte, 63)...)
			c.readPreferences(tc.fields, Report{LTE: tc.bands, NR: []int{1}})
			if c.LTE != nil || c.SA == nil {
				t.Fatal("ambiguous LTE must not be presented as a complete selection or affect independent NR")
			}
		})
	}
}

func TestLTECommonBands(t *testing.T) {
	// Synthetic values follow the published NAS bit layout. Bits absent
	// from the modem's hardware list must never count towards agreement.
	hw, pair := bandTrialTLVs()
	lte, _, err := readHardware(hw)
	if err != nil {
		t.Fatal(err)
	}
	old := wire("9d000e0ae2010080") // high reserved bit deliberately set
	ext := pair[0][0x23]
	check := func(hw []int, old, ext []byte, want, diff int) {
		t.Helper()
		if n, d := compareLTE(hw, old, ext); n != want || d != diff {
			t.Fatalf("got %d comparable / %d different, want %d / %d", n, d, want, diff)
		}
	}
	check(lte, old, ext, 15, 0) // B66 cannot be encoded in 0x15
	old[0] ^= 2                 // B2 not reported by this modem
	check(lte, old, ext, 15, 0)
	old[0] ^= 4 // B3
	check(lte, old, ext, 15, 1)
	check(lte, old[:7], ext, 0, 0)
	check(lte, old, ext[:31], 0, 0)
	check([]int{15, 16, 22, 23, 44, 46, 64, 66}, wire("ffffffffffffffff"), make([]byte, 32), 0, 0)
	check([]int{1, 43, 66}, make([]byte, 8), make([]byte, 32), 0, 0)
	check([]int{1, 43, 66}, wire("0000000000040000"), make([]byte, 32), 2, 1)
	c := unknownClient(Observed)
	c.readPreferences(map[byte][]byte{0x15: wire("0100000000040000")}, Report{LTE: []int{1, 43}})
	if c.LTE == nil || len(c.LTE.Missing) != 0 || c.LTEConflict {
		t.Fatal("well-defined legacy selection lost")
	}
}

// Both captures have valid but independent legacy masks. The second one
// disagrees on B3, despite being stable across reads. Neither client is a
// SIM slot. The script fixtures reject any extra request, including cell GETs.
func TestLTEOverlapBoundClients(t *testing.T) {
	for _, drift := range []bool{false, true} {
		var sockets []*scriptedSocket
		for pass := range 2 {
			s := dualScripts(t, false)
			hw, pair := bandTrialTLVs()
			s[0].recvQ[2].data = reply(t, "4500", tlv(0x12, hw[0x12])+tlv(0x13, hw[0x13])).recvQ[2].data
			for i, p := range pair {
				old := wire("9d000e0ae2010080")
				if i == 1 {
					old[0] ^= 4
				}
				if i == 0 && drift && pass == 1 {
					old[7] ^= 64
				}
				fields := tlv(0x11, p[0x11]) + tlv(0x15, old) + tlv(0x23, p[0x23]) + tlv(0x2c, p[0x2c]) + tlv(0x2d, p[0x2d])
				s[3+i].recvQ[3].data = reply(t, "3400", fields).recvQ[2].data
				if i == 1 && pass == 1 {
					s[3+i].recvQ[4].data = reply(t, "0f01", "").recvQ[2].data
				}
			}
			sockets = append(sockets, s...)
		}
		n := 0
		r := checkConsistency(t.Context(), func() (transport, error) {
			if n >= len(sockets) {
				t.Fatal("extra probe")
			}
			n++
			return sockets[n-1], nil
		})
		for _, s := range sockets {
			if !s.closed || len(s.sendQ)+len(s.recvQ) > 0 {
				t.Fatal("incomplete probe")
			}
		}
		a, b := r[0], r[1]
		if !a.NRReceiptOnly || a.NR != "unknown" || b.NRReceiptOnly || b.NR != "unknown" {
			t.Fatal("NR receipt inferred from a single response", r)
		}
		if b.Masks != Observed || !b.LegacyLTE || b.ComparedLTE != 15 || b.DifferentLTE != 1 {
			t.Fatal("stable LTE disagreement lost", b)
		}
		if drift {
			if a.Masks != Ambiguous || a.ComparedLTE != 0 {
				t.Fatal("changed raw field still compared", a)
			}
		} else if a.Masks != Observed || !a.LegacyLTE || a.ComparedLTE != 15 || a.DifferentLTE != 0 {
			t.Fatal("missing stable overlap", a)
		}
	}
}
