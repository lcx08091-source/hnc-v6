// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"bytes"
	"encoding/json/v2"
	"testing"
	"testing/synctest"
	"time"
)

func servingQuery(t *testing.T, client int) RFQuery {
	t.Helper()
	q := RFQuery{Base: controlFixture(t), Client: client}
	q.Base.NRAckOnly = [2]bool{true, true}
	return q
}

// Exact scripted bindings. Only the selected socket may perform the
// additional GETs, after both policies and both lock tables were checked.
func servingScripts(t *testing.T, client int, m *servingFixture) []*scriptedSocket {
	hw, pair := bandTrialTLVs()
	d := dmsOnly(t)
	d.recvQ[2].data = reply(t, "4500", tlv(0x12, hw[0x12])+tlv(0x13, hw[0x13])).recvQ[2].data
	caps := make([]byte, 36)
	caps[0], caps[8], caps[10], caps[11], caps[28], caps[29], caps[35] = 34, 0x1a, 0x28, 0x20, 0x80, 1, 0xc0
	if m != nil && m.reg != nil {
		caps[6] = 0x10
	}
	sockets := []*scriptedSocket{d, reply(t, "1e00", tlv(0x10, caps)), uimScript(t, tlv(0x10, wire(uimPair))), ddsScript(t, "")}
	order := [2]int{0, 1}
	if client == 1 {
		order = [2]int{1, 0}
	}
	for _, i := range order {
		s := reply(t, "4500", "")
		s.sendQ[1].data = []string{primaryRequest, secondaryRequest}[i]
		p := pair[i]
		p[0x15] = p[0x23][:8]
		addServingGET(t, s, "3400", p)
		addServingGET(t, s, "d700", servingFields{0x10: {0}})
		addServingGET(t, s, "0f01", nil)
		if i+1 == client && m != nil {
			addServingGET(t, s, "3100", m.rf)
			if m.cells != nil {
				addServingGET(t, s, "4300", m.cells)
			}
			if m.sys != nil {
				addServingGET(t, s, "4d00", m.sys)
			}
			if m.reg != nil {
				addServingGET(t, s, "2400", m.reg)
			}
		}
		sockets = append(sockets, s)
	}
	return append(sockets, uimScript(t, tlv(0x10, wire(uimPair))))
}

// A SET is allowed only after the last UIM socket has closed. The worker
// must use the same selected endpoint and match every fixed payload byte.
type servingSET struct {
	*scriptedSocket
	lastUIM      *scriptedSocket
	frame, reply string
	sent         bool
}

func (s *servingSET) send(addr endpoint, b []byte) error {
	if len(s.sendQ) > 0 {
		return s.scriptedSocket.send(addr, b)
	}
	if s.sent || s.closed || !s.lastUIM.closed || len(s.recvQ) != 0 || addr != nasAddr || len(b) < 7 ||
		u16(b[1:]) == 0 || !bytes.Equal(replyWithID(s.frame, uint16(u16(b[1:]))), b) {
		s.t.Fatal("unexpected SET or incomplete route check")
	}
	s.sent = true
	s.transaction = uint16(u16(b[1:]))
	s.recvQ = append(s.recvQ, datagram{nasAddr, s.reply})
	return nil
}

func runServingScript(t *testing.T, j ControlJob, s []*scriptedSocket, set *servingSET) ControlResult {
	t.Helper()
	i := 0
	res := control(t.Context(), func() (transport, error) {
		if i >= len(s) || i == 7 && !s[5].closed {
			t.Fatal("unexpected open or prior binding retained")
		}
		i++
		if i == 6 && set != nil {
			set.scriptedSocket, set.lastUIM = s[5], s[6]
			return set, nil
		}
		return s[i-1], nil
	}, j)
	if !res.Valid() || res.Sent != (set != nil) || set != nil && !set.sent ||
		(res.Serving != nil) != (j.Op == "serving" && res.State == Observed) || (res.RF != nil) != (j.Op == "rf" && res.State == Observed) {
		t.Fatal("incorrect private result", j.Op, res.State)
	}
	for n, sock := range s {
		if !sock.closed || len(sock.sendQ)+len(sock.recvQ) != 0 {
			t.Fatal("socket not consumed and closed", n)
		}
	}
	return res
}

func TestServingIndependentRebind(t *testing.T) {
	for client := 1; client <= 2; client++ {
		q := servingQuery(t, client)
		j := ControlJob{Op: "serving", RF: &q}
		m := nrSample(269, 630048, 989, 1)
		full := func() []*scriptedSocket { return append(servingScripts(t, client, &m), servingScripts(t, 0, nil)...) }
		got := runServingScript(t, j, full(), nil)
		if got.Serving == nil || got.Serving.Target == nil || *got.Serving.Target != (CellInput{78, 630048, 989, 1}) ||
			got.Serving.Basis != "split" || !got.Snapshot.Same(q.Base) {
			t.Fatal("wrong serving observation")
		}
		for _, change := range []func([]*scriptedSocket){
			func(s []*scriptedSocket) { s[10] = ddsScript(t, "10040001000000") },
			func(s []*scriptedSocket) { s[11].recvQ[5] = reply(t, "0f01", "10040002000000").recvQ[2] },
			func(s []*scriptedSocket) { s[12].recvQ[5] = reply(t, "0f01", "ff0000").recvQ[2] },
		} {
			s := full()
			change(s)
			if r := runServingScript(t, j, s, nil); r.State != Ambiguous || r.Snapshot != nil {
				t.Fatal("published stale observation")
			}
		}
		s := servingScripts(t, client, &m)
		s[6] = uimScript(t, tlv(0x10, wire("010000000001ffff02"+uimA+uimB)))
		if r := runServingScript(t, j, s, nil); r.State != Ambiguous || r.Snapshot != nil {
			t.Fatal("published after UIM remap")
		}
		m.reg = nil
		if r := runServingScript(t, j, full(), nil); r.Serving == nil || r.Serving.Why != "registration" {
			t.Fatal("unadvertised registration")
		}
		m = servingFixture{rf: rf70(8, 120, 101), cells: intra70(101, 5)}
		if r := runServingScript(t, j, full(), nil); r.Serving == nil || r.Serving.Target == nil ||
			*r.Serving.Target != (CellInput{1, 101, 5, -1}) || r.Serving.Basis != "lte" {
			t.Fatal("wrong LTE observation")
		}
		// The original RF operation stops at the band list.
		m.cells = nil
		j.Op = "rf"
		if r := runServingScript(t, j, servingScripts(t, client, &m), nil); r.RF == nil || len(r.RF.LTE) != 1 || r.RF.LTE[0] != 1 {
			t.Fatal("RF-only path changed")
		}
	}
}

func TestServingBoundDeadlines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := servingQuery(t, 2)
		j := ControlJob{Op: "serving", RF: &q}
		m := nrSample(269, 630048, 1007, 1)
		s := append(servingScripts(t, 2, &m), servingScripts(t, 0, nil)...)
		s[5].recvQ = s[5].recvQ[:9]
		start := time.Now()
		if r := runServingScript(t, j, s, nil); r.Serving == nil || r.Serving.Why != "registration" || time.Since(start) != 700*time.Millisecond {
			t.Fatal("unbounded optional registration")
		}
		s = servingScripts(t, 2, &m)[:6]
		s[5].recvQ = s[5].recvQ[:7]
		s[5].sendQ = s[5].sendQ[:7]
		start = time.Now()
		if r := runServingScript(t, j, s, nil); r.State != Timeout || r.Snapshot != nil || time.Since(start) != 5*time.Second {
			t.Fatal("missing deadline")
		}
	})
}

func nrChannelJob(t *testing.T, q RFQuery) ControlJob {
	t.Helper()
	source := CellInput{78, 630048, 989, 1}
	target := source
	target.PCI = -1
	p, err := q.Base.PlanNR71(q.Client, "nr_channel", &target, true)
	if err != nil {
		t.Fatal(err)
	}
	j := ControlJob{Op: "apply", Plan: &p, Target: &target, Source74: &source, Basis74: "split"}
	b, err := json.Marshal(j)
	var round ControlJob
	if err != nil || json.Unmarshal(b, &round, json.RejectUnknownMembers(true)) != nil || round.Source74 == nil ||
		*round.Source74 != source || round.Basis74 != "split" {
		t.Fatal("lost serving tuple on private pipe")
	}
	return round
}

func TestServingBoundDispatch(t *testing.T) {
	const frame = "0001000e0113000104000100000011090001209d090001000000"
	for _, tc := range []struct {
		code     string
		state    State
		rejected bool
	}{
		{"00000000", Observed, false}, {"01005200", Denied, true}, {"01000500", Busy, true},
		{"01004700", Unavailable, true}, {"01000000", Invalid, false}, {"00005200", Invalid, false},
	} {
		q := servingQuery(t, 2)
		j := nrChannelJob(t, q)
		m := nrSample(269, 630048, 989, 1)
		s := servingScripts(t, 2, &m)
		repeatServingPolicy(s[5])
		set := &servingSET{frame: frame, reply: "0201000e010700020400" + tc.code}
		got := runServingScript(t, j, s, set)
		if got.State != tc.state || got.Rejected != tc.rejected || got.Ack != (tc.state == Observed) || !got.Snapshot.Same(q.Base) {
			t.Fatal("unexpected SET outcome", got.State)
		}
	}
	for _, fault := range []string{"handover", "basis", "registration", "map"} {
		q := servingQuery(t, 1)
		j := nrChannelJob(t, q)
		m := nrSample(269, 630048, 989, 1)
		switch fault {
		case "handover":
			j.Source74.PCI++
		case "basis":
			j.Basis74 = "sys"
		case "registration":
			m.reg = nil
		}
		s := servingScripts(t, 1, &m)
		if fault == "map" {
			repeatServingPolicy(s[5])
			s[6] = uimScript(t, tlv(0x10, wire("010000000001ffff02"+uimA+uimB)))
		} else {
			s = s[:6]
		}
		if r := runServingScript(t, j, s, nil); r.State != Ambiguous || !r.NotSent || r.Rejected || r.Snapshot != nil {
			t.Fatal("stale live dispatch", fault)
		}
	}
	// The same check works for an explicit empty baseline. Omitting both
	// live fields there preserves the existing manual, location-free path.
	q := servingQuery(t, 1)
	q.Base.NRKeys[0], q.Base.NRAckOnly[0] = "empty", false
	j := nrChannelJob(t, q)
	for _, live := range []bool{true, false} {
		m := nrSample(269, 630048, 989, 1)
		s := servingScripts(t, 1, &m)
		if !live {
			j.Source74, j.Basis74 = nil, ""
			s = servingScripts(t, 1, nil)
		}
		s[5].recvQ[5] = reply(t, "0f01", "10040002000000").recvQ[2]
		if live {
			repeatServingPolicy(s[5])
		}
		got := runServingScript(t, j, s, &servingSET{frame: frame, reply: "0201000e01070002040000000000"})
		if !got.Ack || j.Plan.AckTrial71 {
			t.Fatal("explicit empty baseline changed")
		}
	}
}

func TestServingRequestIsolation(t *testing.T) {
	q := servingQuery(t, 2)
	for _, mutate := range []func(*ControlJob){
		func(j *ControlJob) { j.Source74 = nil; j.Basis74 = "" },
		func(j *ControlJob) { j.Source74 = nil },
		func(j *ControlJob) { j.Source74.PCI = -1 },
		func(j *ControlJob) { j.Source74.PCI = 1008 },
		func(j *ControlJob) { j.Source74.Band = 77 },
		func(j *ControlJob) { j.Source74.Channel += 96 },
		func(j *ControlJob) { j.Source74.SCS++ },
		func(j *ControlJob) { j.Basis74 = "derived" },
		func(j *ControlJob) { j.Basis74 = "" },
		func(j *ControlJob) { j.Basis74 = "lte" },
		func(j *ControlJob) { j.Op = "restore"; j.Target = nil },
		func(j *ControlJob) { j.Op = "probe"; j.Plan = nil; j.Target = nil },
		func(j *ControlJob) { j.Op = "serving"; j.RF = &q },
		func(j *ControlJob) { *j = ControlJob{Op: "serving"} },
		func(j *ControlJob) { *j = ControlJob{Op: "rf", RF: &q, Source74: j.Source74, Basis74: "split"} },
		func(j *ControlJob) { *j = ControlJob{Op: "probe", RF: &q} },
	} {
		j := nrChannelJob(t, q)
		mutate(&j)
		if r := runServingScript(t, j, nil, nil); r.State != Invalid {
			t.Fatal("invalid job reached transport")
		}
	}
	for _, msg := range []uint16{getServingSystem, getSystemInfo} {
		if _, err := exchange(t.Context(), nil, nasAddr, nas, msg, -1); err != errMalformed {
			t.Fatal("unbound GET allowed")
		}
	}
}

func TestServingBoundLTE(t *testing.T) {
	q := servingQuery(t, 1)
	target := CellInput{1, 101, 5, -1}
	p, err := q.Base.Plan(1, "lte_pci", nil, &target)
	if err != nil {
		t.Fatal(err)
	}
	j := ControlJob{Op: "apply", Plan: &p, Target: &target, Source74: &target, Basis74: "lte"}
	m := servingFixture{rf: rf70(8, 120, 101), cells: intra70(101, 6)}
	if got := runServingScript(t, j, servingScripts(t, 1, &m)[:6], nil); !got.NotSent || got.State != Ambiguous || got.Snapshot != nil {
		t.Fatal("LTE handover accepted")
	}
	m.cells = intra70(101, 5)
	set := &servingSET{frame: "000100d8000e000107000105006500000010010001", reply: "020100d800070002040000000000"}
	s := servingScripts(t, 1, &m)
	repeatServingPolicy(s[5])
	if got := runServingScript(t, j, s, set); !got.Ack {
		t.Fatal("bound LTE write failed")
	}
}

func TestReceiptRestoreWithoutService(t *testing.T) {
	q := servingQuery(t, 1)
	p := nrChannelJob(t, q).Plan
	j := ControlJob{Op: "restore", Plan: p}
	for _, body := range []string{"", "ff0000", "10040002000000", "1004000100000012090001809d090001000000"} {
		s := servingScripts(t, 1, nil)
		s[5].recvQ[5] = reply(t, "0f01", body).recvQ[2]
		if r := runServingScript(t, j, s, nil); !r.NotSent || r.State != Ambiguous {
			t.Fatal("cleared unknown or foreign policy")
		}
	}
	s := servingScripts(t, 1, nil)
	s[5].recvQ[5] = reply(t, "0f01", "1004000100000012090001209d090001000000").recvQ[2]
	set := &servingSET{frame: "0001000e01070001040002000000", reply: "0201000e01070002040000000000"}
	if r := runServingScript(t, j, s, set); !r.Ack || !p.Applied(*r.Snapshot) {
		t.Fatal("verified target could not be cleared without serving-cell access")
	}
}

// Replay only the policy, LTE lock and NR lock GETs on the same selected
// binding. No second discovery, NAS_BIND or serving-cell read is permitted.
func repeatServingPolicy(s *scriptedSocket) {
	s.sendQ = append(s.sendQ, s.sendQ[2:5]...)
	s.recvQ = append(s.recvQ, s.recvQ[3:6]...)
}

func TestServingConcurrentPolicy(t *testing.T) {
	for _, tc := range []struct {
		name        string
		fromEnd     int
		msg, fields string
	}{
		{"foreign NR target", 1, "0f01", "1004000100000012090001809d090001000000"},
		{"requested NR target already set", 1, "0f01", "1004000100000012090001209d090001000000"},
		{"receipt now unknown", 1, "0f01", "ff0000"},
		{"receipt now empty", 1, "0f01", "10040002000000"},
		{"new LTE target", 2, "d700", "1005000105006500"},
		{"selected policy changed", 3, "3400", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := servingQuery(t, 2)
			j := nrChannelJob(t, q)
			m := nrSample(269, 630048, 989, 1)
			s := servingScripts(t, 2, &m)[:6]
			selected := s[5]
			repeatServingPolicy(selected)
			// The first check, RF, cell, system info and registration all
			// match. Only the post-measurement policy has changed.
			fields := tc.fields
			if tc.msg == "3400" {
				b := q.Base.Profiles[q.Client-1]
				b.Mode[0] = 0x40
				fields = tlv(0x11, b.Mode[:]) + tlv(0x15, b.Legacy[:]) + tlv(0x23, b.LTE[:]) + tlv(0x2c, b.SA[:]) + tlv(0x2d, b.NSA[:])
			}
			selected.recvQ[len(selected.recvQ)-tc.fromEnd] = reply(t, tc.msg, fields).recvQ[2]
			r := runServingScript(t, j, s, nil)
			if r.State != Ambiguous || !r.NotSent || r.Sent || r.Rejected || r.Snapshot != nil {
				t.Fatal("concurrent change authorized a live SET")
			}
		})
	}
}

func TestServingReboundDisplacement(t *testing.T) {
	q := servingQuery(t, 1)
	p := nrChannelJob(t, q).Plan
	applied, ok := p.desired()
	if !ok {
		t.Fatal("bad plan")
	}
	q.Base = applied
	replacement := func() []*scriptedSocket {
		s := servingScripts(t, 0, nil)
		s[4].recvQ[5] = reply(t, "0f01", "1004000100000012090001809d090001000000").recvQ[2]
		return s
	}
	independent := runServingScript(t, ControlJob{Op: "probe"}, replacement(), nil)
	if !independent.Valid() || independent.Snapshot == nil || !p.Replaced(*independent.Snapshot) {
		t.Fatal("fixture is not a valid replacement")
	}
	m := nrSample(269, 630048, 989, 1)
	s := servingScripts(t, 1, &m)
	s[5].recvQ[5] = reply(t, "0f01", "1004000100000012090001209d090001000000").recvQ[2]
	out := runServingScript(t, ControlJob{Op: "serving", RF: &q}, append(s, replacement()...), nil)
	if out.State != Ambiguous || out.Serving != nil || out.RF != nil {
		t.Fatal("worker published a stale reading")
	}
	if !out.Valid() || out.Snapshot == nil || !p.Replaced(*out.Snapshot) {
		t.Fatal("replacement evidence lost after measurement")
	}
	// A changed policy on the first pass needs no serving GETs but
	// must still be checked against the second UIM reading.
	first := replacement()
	first[4], first[5] = first[5], first[4]
	out = runServingScript(t, ControlJob{Op: "serving", RF: &q}, first, nil)
	if !out.Valid() || out.State != Ambiguous || out.Serving != nil || out.Snapshot == nil || !p.Replaced(*out.Snapshot) {
		t.Fatal("replacement evidence lost before measurement")
	}
}
