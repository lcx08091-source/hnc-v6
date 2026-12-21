// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"context"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func tlv(tag byte, data []byte) string {
	return hex.EncodeToString(append([]byte{tag, byte(len(data)), byte(len(data) >> 8)}, data...))
}
func reply(t *testing.T, id, fields string) *scriptedSocket {
	q := nasOnly(t)
	q.sendQ[1].data = "000100" + id + "0000"
	size := len(fields)/2 + 7
	q.recvQ[2].data = "020100" + id + hex.EncodeToString([]byte{byte(size), byte(size >> 8)}) + "02040000000000" + fields
	return q
}
func dualScripts(t *testing.T, radio bool) []*scriptedSocket {
	caps := make([]byte, 36)
	caps[0] = 34
	caps[2+6] = 0x18
	caps[2+8] = 0x28
	caps[2+26] = 0x80
	caps[2+27] = 1
	caps[2+33] = 0xc0
	sockets := []*scriptedSocket{dmsOnly(t), nasOnly(t), reply(t, "1e00", tlv(0x10, caps))}
	for i, req := range []string{primaryRequest, secondaryRequest} {
		s := reply(t, "4500", "")
		s.sendQ[1].data = req
		add := func(id, body string) {
			q := reply(t, id, body)
			s.sendQ = append(s.sendQ, q.sendQ[1])
			s.recvQ = append(s.recvQ, q.recvQ[2])
		}
		lte, sa, nsa := make([]byte, 32), make([]byte, 64), make([]byte, 64)
		lte[0], lte[8], sa[9], nsa[32] = 1, 2, 32, 1
		if i == 0 {
			sa[32], nsa[9] = 1, 32
		}
		add("3400", "1102005000"+tlv(0x23, lte)+tlv(0x2c, sa)+tlv(0x2d, nsa))
		if i == 0 {
			if radio {
				add("4300", tlv(0x2e, wire(nrCellChannel))+tlv(0x2f, wire(nrCellBody)))
			}
			add("0f01", "")
			add("d700", "10010000")
		} else {
			if radio {
				add("4300", tlv(0x13, wire(intraBody))+tlv(0x14, wire(interBody))+tlv(0x27, wire(extIntra))+tlv(0x28, wire(extInter)))
			}
			add("0f01", "10040002000000")
			add("d700", "1005000101003412")
		}
		sockets = append(sockets, s)
	}
	return sockets
}
func checkDual(t *testing.T, r DualReport, radio bool) {
	t.Helper()
	a, b := r.Clients[0], r.Clients[1]
	if !r.Valid() || r.Radio != radio || r.Hardware != Observed || r.Policy != Observed || !r.LTEPolicy || r.SAPolicy || r.NSAPolicy || a.Binding != Observed || b.Binding != Observed || a.Mode != "lte_nr" || b.Mode != "lte_nr" {
		t.Fatal("missing unbound or bound observations", r)
	}
	if a.LTE == nil || a.SA == nil || a.NSA == nil || b.SA == nil || b.NSA == nil || len(a.LTE.Missing)+len(a.SA.Missing)+len(a.NSA.Missing) != 0 || !slices.Equal(b.SA.Missing, []int{257}) || !slices.Equal(b.NSA.Missing, []int{78}) {
		t.Fatal("wrong missing bands")
	}
	if a.LTELock != "empty" || a.NRLock != "unknown" || b.LTELock != "locked" || b.NRLock != "unlocked" {
		t.Fatal("wrong lock status", r)
	}
	if radio && (!a.NRServing || a.Neighbors != nil || !b.LTEServing || b.Neighbors == nil || *b.Neighbors != 3) {
		t.Fatal("cell count", r)
	}
	if !radio && (a.Cells != Unavailable || b.Cells != Unavailable) {
		t.Fatal("unexpected cell reads")
	}
	raw, err := json.Marshal(r)
	var got DualReport
	if err != nil || json.Unmarshal(raw, &got, json.RejectUnknownMembers(true)) != nil || !got.Valid() {
		t.Fatal("worker round trip", string(raw), err)
	}
	for _, key := range []string{`"lte_policy":true`, `"missing":[]`, `"hardware":"observed"`, `"clients":[`} {
		if !strings.Contains(string(raw), key) {
			t.Fatal(key, string(raw))
		}
	}
	for _, priv := range []string{"590275", "70000", "70001", "4660", "channel", "pci", "mask", "rsrp"} {
		if strings.Contains(strings.ToLower(string(raw)), priv) {
			t.Fatal("private output", priv)
		}
	}
}
func simulateDual(t *testing.T, ctx context.Context, radio bool, scripts []*scriptedSocket) DualReport {
	t.Helper()
	i := 0
	r := inspectDual(ctx, func() (transport, error) {
		if i >= len(scripts) || i > 0 && !scripts[i-1].closed {
			t.Fatal("unexpected request or unclosed client")
		}
		i++
		return scripts[i-1], nil
	}, radio)
	for _, s := range scripts {
		if !s.closed || len(s.sendQ)+len(s.recvQ) > 0 {
			t.Fatal("incomplete exchange")
		}
	}
	if !r.Valid() {
		t.Fatal("inconsistent worker report", r)
	}
	return r
}

func TestDualQueries(t *testing.T) {
	for _, radio := range []bool{false, true} {
		checkDual(t, simulateDual(t, t.Context(), radio, dualScripts(t, radio)), radio)
	}
	for _, id := range []uint16{0x33, 0xd8, 0x10e, bindNAS, 0x31, 99, 0xffff} {
		for _, sub := range []int{-1, 0, 1, 2} {
			if id == bindNAS && (sub == 0 || sub == 1) {
				continue
			}
			if _, err := exchange(t.Context(), nil, nasAddr, nas, id, sub); !errors.Is(err, errMalformed) {
				t.Fatal("unexpected command")
			}
		}
	}
}
func TestDualFallback(t *testing.T) {
	// A rejected unbound preference is never copied onto bound clients.
	s := dualScripts(t, true)
	s[1].recvQ[2].data = "0201003400070002040001005e00"
	s[3].recvQ[2].data = "0201004500070002040001005200"
	s[3].recvQ, s[3].sendQ = s[3].recvQ[:3], s[3].sendQ[:2]
	x := simulateDual(t, t.Context(), true, s)
	if x.Policy == Observed || x.Clients[0].Binding != Denied || !x.Clients[1].LTEServing || x.Clients[1].Mode != "lte_nr" {
		t.Fatal("cross subscription contamination", x)
	}
	// A different port after capability discovery must never receive a bind.
	s = dualScripts(t, false)
	s[4].recvQ[0].data = "040000000300000001000000070000001f000000"
	s[4].recvQ, s[4].sendQ = s[4].recvQ[:2], s[4].sendQ[:1]
	x = simulateDual(t, t.Context(), false, s)
	if x.Clients[1].Binding != Ambiguous || x.Clients[0].Binding != Observed {
		t.Fatal(x)
	}
	s = dualScripts(t, false)
	s[2] = reply(t, "1e00", "100300010080")
	x = simulateDual(t, t.Context(), false, s[:3])
	if x.Clients[0].Binding != Missing || x.Policy != Observed {
		t.Fatal("missing bind", x)
	}
	s = dualScripts(t, false)
	s[2] = reply(t, "1e00", "100300040000")
	x = simulateDual(t, t.Context(), false, s[:3])
	if x.Clients[0].Binding != Invalid {
		t.Fatal("bad length", x)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if r := simulateDual(t, ctx, true, nil); r.Hardware != Unavailable {
		t.Fatal(r)
	}
}

func TestDualDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		s := dualScripts(t, true)
		// First subscription stalls on its own Cell Location response.
		s[3].recvQ = s[3].recvQ[:4]
		s[3].sendQ = s[3].sendQ[:4]
		x := simulateDual(t, t.Context(), true, s)
		if x.Clients[0].Cells != Timeout || !x.Clients[1].LTEServing || time.Since(start) > 1500*time.Millisecond {
			t.Fatal(x, time.Since(start))
		}
	})
}

func TestDualRejectMixedWorkerResults(t *testing.T) {
	base := simulateDual(t, t.Context(), true, dualScripts(t, true))
	for name, edit := range map[string]func(*DualReport){
		"scope":              func(d *DualReport) { d.Radio = false },
		"hardware":           func(d *DualReport) { d.Hardware = Denied },
		"policy":             func(d *DualReport) { d.Policy = Timeout },
		"unordered":          func(d *DualReport) { d.LTE = []int{66, 1} },
		"nr limit":           func(d *DualReport) { d.NR = []int{513} },
		"binding":            func(d *DualReport) { d.Clients[1].Binding = Denied },
		"malformed mode":     func(d *DualReport) { d.Clients[1].Mode = "unknown-identity" },
		"unconfirmed lock":   func(d *DualReport) { d.Clients[0].NRLock = "empty" },
		"bad LTE lock":       func(d *DualReport) { d.Clients[0].LTELock = "unlocked" },
		"missing field":      func(d *DualReport) { d.Clients[0].LTE = &BandSelection{} },
		"unsupported band":   func(d *DualReport) { d.Clients[1].SA = &BandSelection{[]int{50}} },
		"all missing":        func(d *DualReport) { d.Clients[1].NSA = &BandSelection{[]int{78, 257}} },
		"wrong scope":        func(d *DualReport) { d.Clients[0].Cells = Unavailable },
		"candidate overflow": func(d *DualReport) { n := 820; d.Clients[1].Neighbors = &n },
		"no list":            func(d *DualReport) { d.Clients[1].Neighbors = nil },
		"no data":            func(d *DualReport) { d.Clients[0].NRServing = false },
	} {
		d := base
		edit(&d)
		if d.Valid() {
			t.Error(name)
		}
	}
}

func TestDualMasks(t *testing.T) {
	hw := Report{LTE: []int{1, 66}, NR: []int{1, 3, 5, 8, 20, 28, 38, 40, 41, 66, 77, 78}}
	mask := make([]byte, 64)
	for _, b := range []int{1, 3, 5, 8, 28, 41, 77, 78} {
		mask[(b-1)/8] |= 1 << uint((b-1)%8)
	}
	c := unknownClient(Observed)
	c.readPreferences(map[byte][]byte{0x11: {0x10, 0}, 0x15: wire("0100000000000000"), 0x2c: mask, 0x2d: mask}, hw)
	if c.Mode != "lte" || c.LTE != nil || c.SA == nil || c.NSA == nil || !slices.Equal(c.SA.Missing, []int{20, 38, 40, 66}) || !slices.Equal(c.SA.Missing, c.NSA.Missing) {
		t.Fatal(c)
	}
	for _, bad := range [][]byte{nil, mask[:63], make([]byte, 64), make([]byte, 65)} {
		if selection(hw.NR, bad, 64) != nil {
			t.Fatal("invalid mask compared")
		}
	}
	for _, f := range []map[byte][]byte{{2: {0, 0, 0, 0}}, {2: {0, 0, 0, 0}, 0x10: {2, 0, 0, 0}, 0x11: {0}}, {0x10: {1, 0, 0, 0}, 0x12: {0}}} {
		if readLock(getNRLock, f) != "unknown" {
			t.Fatal("unconfirmed lock interpreted")
		}
	}
}

func FuzzDualFields(f *testing.F) {
	f.Add(wire("02000000"), wire("01020304"), make([]byte, 64))
	f.Fuzz(func(t *testing.T, kind, target, mask []byte) {
		raw := map[byte][]byte{2: {0, 0, 0, 0}, 0x10: kind, 0x11: target, 0x12: target, 0x23: mask, 0x2c: mask, 0x2d: mask}
		r := DualReport{Report: Report{Hardware: Observed, Policy: Unavailable, LTE: []int{1, 66}, NR: []int{38, 77, 257}}}
		c := unknownClient(Observed)
		c.readPreferences(raw, r.Report)
		c.LTELock = readLock(getLTELock, raw)
		c.NRLock = readLock(getNRLock, raw)
		r.Clients = [2]DualClient{c, unknownClient(Missing)}
		if !r.Valid() {
			t.Fatal("invalid decoded result")
		}
	})
}
