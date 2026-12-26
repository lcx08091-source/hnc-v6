// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"bytes"
	"encoding/binary"
	"encoding/json/v2"
	"fmt"
	"testing"
)

func rf70(rat, class, channel int) map[byte][]byte {
	b := []byte{1, byte(rat), byte(class), byte(class >> 8)}
	return map[byte][]byte{2: make([]byte, 4), 0x11: binary.LittleEndian.AppendUint32(b, uint32(channel))}
}
func intra70(ch, pci int) map[byte][]byte {
	b := wire(intraBody)
	binary.LittleEndian.PutUint16(b[10:], uint16(ch))
	binary.LittleEndian.PutUint16(b[12:], uint16(pci))
	binary.LittleEndian.PutUint16(b[19:], uint16(pci))
	b[18] = 2
	return map[byte][]byte{2: make([]byte, 4), 0x13: b[:39], 0x27: binary.LittleEndian.AppendUint32(nil, uint32(ch))}
}

type servingFields = map[byte][]byte

// Synthetic GT7-like split service. Irrelevant identifier fields carry a
// marker that must never appear in the worker's response.
type servingFixture struct {
	rf, cells, sys, reg servingFields
}

func nrSample(class, ch, pci, scs int) servingFixture {
	le := binary.LittleEndian
	row := wire(nrCellBody)
	le.PutUint16(row[14:], uint16(pci))
	d := make([]byte, 29)
	copy(d, wire("0102010200000100"))
	copy(d[20:], "PRIVATE")
	return servingFixture{
		rf:    rf70(12, class, ch),
		cells: servingFields{0x2e: le.AppendUint32(nil, uint32(ch)), 0x2f: row},
		sys: servingFields{0x14: {0, 0, 0}, 0x4a: {2, 0, 0}, 0x4b: d, 0x54: le.AppendUint16(nil, uint16(pci)),
			0x5d: le.AppendUint32(nil, uint32(scs)), 0x60: le.AppendUint32(nil, uint32(ch))},
		reg: servingFields{1: wire("01000100010c"), 0x12: []byte("PRIVATE")},
	}
}

func addServingGET(t *testing.T, s *scriptedSocket, id string, fields servingFields) {
	t.Helper()
	var body string
	for tag, b := range fields {
		if tag != 2 { // reply supplies the result
			body += tlv(tag, b)
		}
	}
	r := reply(t, id, body)
	s.sendQ = append(s.sendQ, r.sendQ[1])
	s.recvQ = append(s.recvQ, r.recvQ[2])
}

func (m servingFixture) read(t *testing.T, q RFQuery) ServingCell {
	t.Helper()
	s := &scriptedSocket{t: t}
	addServingGET(t, s, "4300", m.cells)
	if m.sys != nil {
		addServingGET(t, s, "4d00", m.sys)
	}
	if m.reg != nil {
		addServingGET(t, s, "2400", m.reg)
	}
	v, err := readServing(t.Context(), s, nasAddr, q, m.rf, m.reg != nil)
	if err != nil || !v.valid(q.Base) {
		t.Fatal("invalid sample", err)
	}
	return v
}

func TestServingMeasuredNR(t *testing.T) {
	q := RFQuery{Base: controlFixture(t), Client: 1}
	for _, tc := range []struct {
		class, band, ch, pci, scs int
	}{
		{269, 78, 630048, 0, 1}, {269, 78, 630048, 1007, 1},
		{268, 77, 630048, 43, 1}, {259, 41, 510030, 17, 0}, {259, 41, 510030, 17, 1},
	} {
		for _, basis := range []string{"sys", "split"} {
			for _, reg := range []string{"01000100010c", "01020102010c"} {
				m := nrSample(tc.class, tc.ch, tc.pci, tc.scs)
				m.reg[1] = wire(reg)
				if basis == "sys" {
					m.sys[0x4a] = []byte{2, 2, 1}
					m.sys[0x4b][1] = 3
				}
				v := m.read(t, q)
				if v.Target == nil || *v.Target != (CellInput{tc.band, tc.ch, tc.pci, tc.scs}) || v.Basis != basis || v.Why != "" {
					t.Fatal("missing exact measured cell", basis, tc.band, v.Why)
				}
				if fmt.Sprintf("%#v", v) != "[private radio sample]" {
					t.Fatal("private candidate in diagnostics")
				}
				raw, err := json.Marshal(v)
				var round ServingCell
				if err != nil || bytes.Contains(raw, []byte("PRIVATE")) || bytes.Contains(raw, []byte("UFJJVkFURQ")) ||
					json.Unmarshal(raw, &round, json.RejectUnknownMembers(true)) != nil || round.Target == nil ||
					*round.Target != *v.Target || round.Basis != v.Basis || !round.valid(q.Base) {
					t.Fatal("private pipe contract")
				}
			}
		}
	}
}

func TestServingNRRefusals(t *testing.T) {
	q := RFQuery{Base: controlFixture(t), Client: 1}
	for _, tc := range []struct {
		name   string
		mutate func(*servingFixture)
	}{
		{"malformed raster", func(m *servingFixture) { *m = nrSample(269, 630049, 100, 1) }},
		{"invalid PCI", func(m *servingFixture) { *m = nrSample(269, 630048, 1008, 1) }},
		{"no measurement", func(m *servingFixture) { clear(m.cells[0x2f][18:]) }},
		{"short cell", func(m *servingFixture) { m.cells[0x2f] = m.cells[0x2f][:21] }},
		{"partial NR", func(m *servingFixture) { delete(m.cells, 0x2e) }},
		{"intra LTE", func(m *servingFixture) { m.cells[0x13] = wire(intraBody) }},
		{"legacy LTE", func(m *servingFixture) { m.rf[1] = wire("010878006500") }},
		{"legacy malformed", func(m *servingFixture) { m.rf[1] = wire("01") }},
		{"legacy zero band", func(m *servingFixture) { m.rf[1] = wire("010c00000000") }},
		{"legacy only", func(m *servingFixture) { m.rf[1] = wire("010c0d01209d"); delete(m.rf, 0x11) }},
		{"extended LTE", func(m *servingFixture) {
			m.rf[0x11] = append(m.rf[0x11], rf70(8, 120, 101)[0x11][1:]...)
			m.rf[0x11][0]++
		}},
		{"duplicate RF", func(m *servingFixture) { m.rf[0x11] = append(m.rf[0x11], m.rf[0x11][1:]...); m.rf[0x11][0]++ }},
		{"different RF", func(m *servingFixture) { m.rf[0x11][4]++ }},
		{"zero class", func(m *servingFixture) { clear(m.rf[0x11][2:4]) }},
		{"invalid class", func(m *servingFixture) { m.rf[0x11][3] = 0xff }},
		{"nonpreferred NR", func(m *servingFixture) { m.sys[0x4a][1] = 2 }},
		{"partial split", func(m *servingFixture) { m.sys[0x4a][2] = 1 }},
		{"absent NR", func(m *servingFixture) { delete(m.sys, 0x4a) }},
		{"absent LTE", func(m *servingFixture) { delete(m.sys, 0x14) }},
		{"active LTE", func(m *servingFixture) { m.sys[0x14][1] = 2 }},
		{"inferred SCS", func(m *servingFixture) { delete(m.sys, 0x5d) }},
		{"wrong spacing", func(m *servingFixture) { m.sys[0x5d][0] = 0 }},
		{"kHz instead of enum", func(m *servingFixture) { m.sys[0x5d][0] = 30 }},
		{"no system PCI", func(m *servingFixture) { delete(m.sys, 0x54) }},
		{"different system PCI", func(m *servingFixture) { m.sys[0x54][0]++ }},
		{"different system channel", func(m *servingFixture) { m.sys[0x60][0]++ }},
		{"oversize matching channel", func(m *servingFixture) { m.sys[0x60] = append(m.sys[0x60], 0) }},
		{"short domain", func(m *servingFixture) { m.sys[0x4b] = m.sys[0x4b][:28] }},
		{"missing domain", func(m *servingFixture) { delete(m.sys, 0x4b) }},
		{"domain unknown", func(m *servingFixture) { m.sys[0x4b][0] = 0 }},
		{"camped", func(m *servingFixture) { m.sys[0x4b][1] = 4 }},
		{"forbidden unknown", func(m *servingFixture) { m.sys[0x4b][6] = 0 }},
		{"forbidden", func(m *servingFixture) { m.sys[0x4b][7] = 1 }},
		{"registration unknown", func(m *servingFixture) { m.reg = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := nrSample(269, 630048, 0, 1)
			tc.mutate(&m)
			if v := m.read(t, q); v.Target != nil || v.Basis != "" || v.Why == "" {
				t.Fatal("invalid measurement accepted")
			}
		})
	}
	for _, reg := range []string{"", "01000101010c", "03000102010c", "02000100010c", "01000200010c", "01030102010c",
		"01000102020c08", "01000100020c0c", "01000102010c00", "010001ff010c", "010001020108"} {
		m := nrSample(269, 630048, 0, 1)
		m.reg[1] = wire(reg)
		if v := m.read(t, q); v.Why != "registration" {
			t.Fatal("bad registration accepted")
		}
	}
	for _, mutate := range []func(*ControlSnapshot){
		func(s *ControlSnapshot) { s.Profiles[0].Mode[0] = 0x10 },
		func(s *ControlSnapshot) { s.Profiles[0].SA[9] &^= 0x20 },
		func(s *ControlSnapshot) { s.LTEKeys[0] = "unknown" },
	} {
		bad := q
		mutate(&bad.Base)
		if v := nrSample(269, 630048, 0, 1).read(t, bad); v.Why != "policy" {
			t.Fatal("unconfirmed NR policy")
		}
	}
}

func TestServingMeasuredLTE(t *testing.T) {
	q := RFQuery{Base: controlFixture(t), Client: 1}
	for _, tc := range []struct {
		ch, band, class, pci int
		full, want           bool
	}{
		{101, 1, 120, 0, false, true}, {0, 1, 120, 5, false, true}, {101, 1, 120, 503, false, true},
		{101, 1, 120, 504, false, false}, {101, 1, 120, 7, false, false}, {101, 1, 122, 5, false, false},
		{1220, 3, 122, 5, false, false}, {1220, 3, 122, 5, true, true}, {66536, 66, 161, 5, true, true},
		{66536, 66, 161, 5, false, false}, {67200, 66, 161, 5, true, false},
	} {
		q.Base.LTEFull = tc.full
		v := (servingFixture{rf: rf70(8, tc.class, tc.ch), cells: intra70(tc.ch, tc.pci)}).read(t, q)
		if (v.Target != nil) != tc.want || tc.want && (*v.Target != (CellInput{tc.band, tc.ch, tc.pci, -1}) || v.Basis != "lte") {
			t.Fatal("unexpected LTE candidate")
		}
	}
	m := servingFixture{rf: servingFields{2: make([]byte, 4), 1: wire("010878006500")}, cells: intra70(101, 5)}
	delete(m.cells, 0x27)
	if v := m.read(t, q); v.Target == nil || v.Target.Channel != 101 {
		t.Fatal("valid legacy LTE rejected")
	}
	m.cells[0x13][19] = 13
	if v := m.read(t, q); v.Target != nil {
		t.Fatal("substituted neighbor")
	}
	m.cells = intra70(101, 5)
	clear(m.cells[0x13][23:25])
	if v := m.read(t, q); v.Target != nil {
		t.Fatal("unknown RSRP")
	}
	m.cells = intra70(101, 5)
	m.rf[0x11] = wire("020878006500000008780065000000")
	if v := m.read(t, q); v.Target != nil {
		t.Fatal("duplicate RF channel")
	}
	m.rf[0x11][11] = 103
	if v := m.read(t, q); v.Target == nil || v.Target.Channel != 101 {
		t.Fatal("different secondary carrier replaced serving channel")
	}
	m.cells[0x27][0]++
	if v := m.read(t, q); v.Target != nil {
		t.Fatal("mismatched full-width EARFCN")
	}
}

func TestServingResultIsolation(t *testing.T) {
	s := controlFixture(t)
	v := ServingCell{Target: &CellInput{78, 630048, 0, 1}, Basis: "split"}
	for _, bad := range []ServingCell{
		{}, {Basis: "sys"}, {Why: "private details"}, {Why: "radio", Basis: "sys"},
		{Basis: "derived", Target: v.Target}, {Basis: "lte", Target: v.Target}, {Basis: "sys", Target: v.Target, Why: "policy"},
		{Basis: "sys", Target: &CellInput{78, 630048, -1, 1}}, {Basis: "split", Target: &CellInput{78, 630048, 1008, 1}},
		{Basis: "split", Target: &CellInput{0, 630048, 0, 1}}, {Basis: "sys", Target: &CellInput{78, 630049, 0, 1}},
		{Basis: "lte", Target: &CellInput{1, 101, 504, -1}}, {Basis: "lte", Target: &CellInput{1, 101, 1, 0}},
	} {
		if (ControlResult{State: Observed, Snapshot: &s, Serving: &bad}).Valid() {
			t.Fatal("invalid private measurement")
		}
	}
	for _, bad := range []ControlResult{
		{State: Observed, Serving: &v},
		{State: Invalid, Snapshot: &s, Serving: &v},
		{State: Observed, Snapshot: &s, Serving: &v, Sent: true, Ack: true},
		{State: Observed, Snapshot: &s, Serving: &v, RF: &RFBands{LTE: []int{}, NR: []int{78}}},
	} {
		if bad.Valid() {
			t.Fatal("sample escaped read-only pipe")
		}
	}
}
