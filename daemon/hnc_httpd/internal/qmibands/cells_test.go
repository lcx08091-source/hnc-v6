// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import "testing"

// Synthetic NAS 0x0043 measurements. The last LTE intra-frequency PCI is
// zero and has no signal estimate. The inter-frequency list repeats two
// tuples on the first channel, then reuses one PCI on another channel.
const (
	nrCellBody    = "0102030405067654321012345678fe02a1ffc5fc9c00"
	nrCellChannel = "c3010900"
	intraBody     = "01aabbccddeeaddeefbe650005000000000003" +
		"05000000c5fc00000000" + "070000007cfc00000000" + "00000000ff7f00000000"
	interBody = "0102" + "650000000002" + "07000000e0fc00000000" + "05000000ff7f00000000" +
		"660000000001" + "0500000017fc00000000"
	extIntra = "70110100"
	extInter = "027011010071110100"
)

func TestCellsVisibility(t *testing.T) {
	both := map[byte][]byte{0x13: wire(intraBody), 0x14: wire(interBody), 0x2e: wire(nrCellChannel), 0x2f: wire(nrCellBody)}
	// Reuse a receiver to make sure a stale result cannot survive the next reply.
	c := DualClient{Binding: Observed, Mode: "lte_nr"}
	check := func(f map[byte][]byte, expected State, lte, nr bool, n int) {
		t.Helper()
		c.readCells(f)
		got := -1
		if c.Neighbors != nil {
			got = *c.Neighbors
		}
		if c.Cells != expected || c.LTEServing != lte || c.NRServing != nr || got != n || c.Binding != Observed || c.Mode != "lte_nr" {
			t.Fatalf("state=%s lte=%t nr=%t neighbors=%d", c.Cells, c.LTEServing, c.NRServing, got)
		}
	}
	check(both, Observed, true, true, 3)
	both[0x27], both[0x28] = wire(extIntra), wire(extInter)
	check(both, Observed, true, true, 3)
	// Vary bytes containing network and area identifiers without changing the counts.
	for i := 1; i < 10; i++ {
		both[0x13][i] ^= 0xff
	}
	for i := 0; i < 14; i++ {
		both[0x2f][i] ^= 0xff
	}
	check(both, Observed, true, true, 3)
	check(map[byte][]byte{0x14: wire(interBody)}, Observed, false, false, 3)
	check(map[byte][]byte{0x14: {1, 0}}, Observed, false, false, 0)
	servingOnly := wire(intraBody)[:19]
	servingOnly[18] = 0
	check(map[byte][]byte{0x13: servingOnly}, Observed, true, false, 0)
	nr := wire(nrCellBody)
	nr[14], nr[15] = 0, 0
	check(map[byte][]byte{0x2e: wire(nrCellChannel), 0x2f: nr}, Observed, false, true, -1)
	check(map[byte][]byte{2: {0, 0, 0, 0}}, Missing, false, false, -1)
	zero := wire(intraBody)
	zero[10], zero[12], zero[19] = 0, 0, 0
	zero[18] = 1
	check(map[byte][]byte{0x13: zero[:29]}, Observed, true, false, 0)
	zero[23], zero[24] = 0, 0
	check(map[byte][]byte{0x13: zero[:29]}, Invalid, false, false, -1)
}

func TestCellsRejectPartial(t *testing.T) {
	reject := func(f map[byte][]byte) {
		t.Helper()
		n := 2
		c := DualClient{Cells: Observed, LTEServing: true, NRServing: true, Neighbors: &n}
		c.readCells(f)
		if c.Cells != Invalid || c.LTEServing || c.NRServing || c.Neighbors != nil {
			t.Fatal("accepted incomplete cell data")
		}
	}
	for id, field := range map[byte]string{0x13: intraBody, 0x14: interBody, 0x27: extIntra, 0x28: extInter, 0x2e: nrCellChannel, 0x2f: nrCellBody} {
		f := map[byte][]byte{0x13: wire(intraBody), 0x14: wire(interBody), 0x27: wire(extIntra), 0x28: wire(extInter), 0x2e: wire(nrCellChannel), 0x2f: wire(nrCellBody)}
		raw := wire(field)
		for n := 0; n < len(raw); n++ {
			f[id] = raw[:n]
			reject(f)
		}
		f[id] = append(raw, 1)
		reject(f)
	}
	badNR := wire(nrCellBody)
	badNR[14], badNR[15] = 0xf0, 0x03
	badServing := wire(intraBody)
	badServing[12], badServing[13] = 0xf8, 0x01
	badNeighbor := wire(intraBody)
	badNeighbor[19], badNeighbor[20] = 0xf8, 0x01
	badChannel := wire(intraBody)
	badChannel[10], badChannel[11] = 0xff, 0xff
	for _, f := range []map[byte][]byte{
		{0x13: badServing}, {0x13: badNeighbor}, {0x13: badChannel},
		{0x2e: wire(nrCellChannel)}, {0x2f: wire(nrCellBody)},
		{0x2e: wire(nrCellChannel), 0x2f: badNR},
		{0x2e: wire("00000000"), 0x2f: wire(nrCellBody)},
		{0x27: wire(extIntra)}, {0x28: wire(extInter)},
		{0x13: wire(intraBody), 0x27: wire("00000400")},
		{0x14: wire(interBody), 0x28: wire("027011010000000400")},
		{0x14: wire(interBody), 0x28: wire("0170110100")},
		{0x13: make([]byte, 19)},
		// An inter-frequency measurement cannot validate an unfilled serving tuple.
		{0x13: make([]byte, 19), 0x14: wire("010100000000000100000000c5fc00000000")},
	} {
		reject(f)
	}
}

func FuzzCells(f *testing.F) {
	f.Add(wire(intraBody), wire(interBody), wire(extIntra), wire(extInter))
	f.Add([]byte{}, []byte{}, []byte{}, []byte{})
	f.Fuzz(func(t *testing.T, intra, inter, ext, other []byte) {
		var c DualClient
		data := map[byte][]byte{0x13: intra, 0x14: inter}
		if len(ext) > 0 {
			data[0x27] = ext
		}
		if len(other) > 0 {
			data[0x28] = other
		}
		c.readCells(data)
		if c.NRServing || c.Cells == Observed && (!c.LTEServing || c.Neighbors == nil || *c.Neighbors < 0 || *c.Neighbors > (len(intra)+len(inter))/10) || c.Cells != Observed && (c.Neighbors != nil || c.LTEServing) {
			t.Fatal("inconsistent cell summary")
		}
	})
}
