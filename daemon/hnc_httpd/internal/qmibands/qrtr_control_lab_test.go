//go:build hnc_kernel_vm && linux && amd64

// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The server holds synthetic wire values, independently of the planner
// and codecs. Nothing in this test is a device profile or radio reading.
type guestPolicy struct {
	lte, sa, nsa    string
	lteLock, nrLock string
}

func (p guestPolicy) policy() string {
	// Mirror B1 and B3 into the legacy field. Both forms have reserved
	// bits that must not be reconstructed from the hardware band list.
	return "1102005000150800" + p.lte[:2] + "00000000000040" +
		"232000" + p.lte + "2c4000" + p.sa + "2d4000" + p.nsa
}

type guestChange struct {
	client  int
	msg     uint16
	payload string
	after   guestPolicy
	fault   string
}

const (
	guestStart = iota
	guestRF
	guestCell
	guestSystem
	guestServingDone
	guestPostcheck
)

// All three local QRTR servers feed one serialized modem. Only an exact
// request from the endpoint that performed NAS_BIND may change its profile.
type controlModem struct {
	mu              sync.Mutex
	subs            [2]guestPolicy
	uim, remap      string
	bound           [2]endpoint
	dmsRead, listed bool
	uimRead         int
	reads           [2]int
	want            *guestChange
	liveFault       string
	splitService    bool
	unknownFamily   bool
	writes          int
	wantRF          int
	serving         int
	phase           int
	refreshed       int
	rfSocket        endpoint
}

func (m *controlModem) observed() bool {
	return m.dmsRead && m.uimRead == 2 && m.listed && m.reads == [2]int{7, 7}
}

func (m *controlModem) request(service int, src endpoint, q []byte) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	le := binary.LittleEndian
	if len(q) < 7 || q[0] != 0 || le.Uint16(q[1:]) == 0 || int(le.Uint16(q[5:])) != len(q)-7 {
		return nil, errors.New("invalid QMI header or transaction")
	}
	msg, data := le.Uint16(q[3:]), q[7:]
	var fields string
	badTX, rejected := false, false
	switch {
	case service == 2 && msg == 0x45 && len(data) == 0:
		if m.serving != 0 && m.phase != guestStart {
			// The second independent control read has a new DMS query, no RF request, and its own pair of NAS bindings.
			if m.phase != guestServingDone || !m.observed() || m.wantRF != 0 {
				return nil, errors.New("premature second DMS")
			}
			m.phase = guestPostcheck
			m.bound = [2]endpoint{}
			m.reads = [2]int{}
			m.dmsRead, m.listed, m.uimRead = false, false, 0
		}
		m.dmsRead = true
		// Hardware B1, B3, B66 and n41, n78, n257.
		fields = "1208000300010003004200130800030029004e000101"
	case service == 11 && msg == 0x2f && len(data) == 0:
		m.uimRead++
		if m.uimRead == 2 && m.remap != "" {
			m.uim, m.remap = m.remap, ""
		}
		fields = tlv(0x10, wire(m.uim))
	case service != 3:
		return nil, errors.New("unexpected DMS or UIM command")
	case msg == 0x1e && len(data) == 0:
		m.listed = true
		// 0x1e, 0x24, 0x31/33/34, 0x43/45/4d, 0xd7/d8, 0x10e/f and 0x15a.
		mask := make([]byte, 46)
		mask[0], mask[5], mask[6] = 44, 0x40, 0x10
		mask[8], mask[10], mask[11] = 0x1a, 0x28, 0x20
		mask[28], mask[29], mask[35], mask[45] = 0x80, 1, 0xc0, 4
		fields = tlv(0x10, mask)
	case msg == 0x45:
		if len(data) != 4 || !bytes.Equal(data[:3], []byte{1, 1, 0}) || data[3] > 1 {
			return nil, errors.New("malformed NAS binding")
		}
		if slices.Contains(m.bound[:], src) || m.bound[data[3]] != (endpoint{}) || m.reads[data[3]] != 0 {
			return nil, errors.New("repeated NAS binding")
		}
		m.bound[data[3]] = src
	default:
		client := slices.Index(m.bound[:], src) + 1
		if client == 0 {
			return nil, errors.New("unbound NAS transaction")
		}
		i := client - 1
		if m.serving != 0 && m.phase == guestServingDone && len(data) == 0 {
			// After a matching live observation, recheck the selected profile
			// and both lock tables on this socket before the last UIM read.
			want := [...]uint16{0x34, 0x15a, 0x10f}
			if m.serving != client || m.rfSocket != src || m.uimRead != 1 ||
				m.refreshed >= len(want) || msg != want[m.refreshed] {
				return nil, errors.New("incorrect bound policy refresh")
			}
			m.refreshed++
		}
		switch {
		case msg == 0x31 && len(data) == 0:
			if m.wantRF != client || m.serving == 0 && m.want != nil || m.uimRead != 1 || m.reads != [2]int{7, 7} {
				return nil, errors.New("unexpected, unverified or cross-client RF GET")
			}
			m.wantRF = 0
			// Distinct class numbers; the channel bytes must not be exposed.
			fields = "110800010c0d01aabbccdd"
			if client == 2 {
				fields = "01060001087a00aabb"
			}
			if m.serving != 0 {
				if m.phase != guestStart || m.serving != client {
					return nil, errors.New("bad serving GET")
				}
				m.phase = guestRF
				m.rfSocket = src
				// n78, or B66 with full-width EARFCN.
				fields = "110800010c0d01209d0900"
				if client == 2 {
					fields = "1108000108a100e8030100"
				}
			}
		case msg == 0x43 && len(data) == 0:
			if m.serving != client || m.phase != guestRF || m.rfSocket != src || m.uimRead != 1 || m.reads != [2]int{7, 7} {
				return nil, errors.New("stale, unbound or cross-client serving query")
			}
			if client == 1 {
				m.phase = guestCell
				pci := "ef03"
				if m.liveFault == "handover" {
					pci = "ee03"
				}
				fields = "2e0400209d0900" + tlv(0x2f, wire(nrCellBody[:28]+pci+nrCellBody[32:]))
			} else {
				m.phase = guestServingDone
				l := intra70(66536, 0)
				if m.liveFault == "handover" {
					l = intra70(66536, 1)
				}
				fields = tlv(0x13, l[0x13]) + tlv(0x27, l[0x27])
			}
		case msg == 0x4d && len(data) == 0:
			if client != 1 || m.serving != client || m.phase != guestCell || m.rfSocket != src || m.uimRead != 1 || m.reads != [2]int{7, 7} {
				return nil, errors.New("stale, unbound or cross-client system info query")
			}
			m.phase = guestSystem
			pci := "ef03"
			if m.liveFault == "conflict" || m.liveFault == "handover" {
				pci = "ee03"
			}
			status := "020201"
			if m.splitService && m.liveFault != "changed basis" {
				// Service available, true status none, not the preferred path.
				status = "020000"
			}
			// GET 0x4d / 0x4b, 29 bytes: valid PS domain, not forbidden.
			// Synthetic ID bytes follow valid flag at offset 19. No IDs in output.
			info := make([]byte, 29)
			copy(info, wire("0102010200000100"))
			if m.liveFault == "forbidden" {
				info[7] = 1
			}
			info[19] = 1
			copy(info[20:], "987654")
			fields = "1403000000004a0300" + status + tlv(0x4b, info) + "540200" + pci + "5d040001000000600400209d0900"
		case msg == 0x24 && len(data) == 0:
			if client != 1 || m.serving != client || m.phase != guestSystem || m.rfSocket != src || m.uimRead != 1 || m.reads != [2]int{7, 7} {
				return nil, errors.New("stale, unbound or cross-client registration query")
			}
			m.phase = guestServingDone
			if m.liveFault == "competing lock" {
				// Another writer installed a different policy just before
				// the last serving-system response.
				m.subs[i].nrLock = "1004000100000012090001809d090001000000"
			}
			// Registered, CS unknown, PS attached, 3GPP, one RAT (NR).
			fields = "01060001000102010c"
			if m.unknownFamily {
				// Only Selected Network changes. PS attachment and NR remain explicit.
				fields = "01060001000100010c"
				if m.liveFault == "detached" {
					fields = "01060001000200010c"
				}
			}
		case msg == 0x34 && len(data) == 0:
			m.reads[i] |= 1
			fields = m.subs[i].policy()
		case msg == 0x15a && len(data) == 0:
			m.reads[i] |= 2
			fields = m.subs[i].lteLock
		case msg == 0x10f && len(data) == 0:
			m.reads[i] |= 4
			fields = m.subs[i].nrLock
		default:
			w := m.want
			if m.serving != 0 && (m.serving != client || m.phase != guestServingDone || m.rfSocket != src || m.refreshed != 3) {
				return nil, errors.New("SET without measurements and policy refresh on this binding")
			}
			if w == nil || !m.observed() || w.client != client || w.msg != msg || !bytes.Equal(data, wire(w.payload)) {
				return nil, fmt.Errorf("unauthorized, duplicate or mismatched NAS request msg=%04x", msg)
			}
			m.want = nil // a second SET in the same invocation is a failure
			m.writes++
			rejected = w.fault == "rejected"
			if !rejected && w.fault != "no effect" {
				m.subs[i] = w.after
			}
			badTX = w.fault == "wrong transaction"
		}
	}
	ans := append([]byte{2, q[1], q[2], q[3], q[4], 0, 0, 2, 4, 0, 0, 0, 0, 0}, wire(fields)...)
	le.PutUint16(ans[5:], uint16(len(ans)-7))
	if rejected {
		ans[10], ans[12] = 1, 82
	}
	if badTX {
		ans[1] ^= 1
	}
	return ans, nil
}

func (m *controlModem) serve(ctx context.Context, service int, s transport) error {
	for {
		src, q, err := s.receive(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return err
		}
		if src.node != s.localNode() || src.port == 0 {
			return errors.New("unexpected QRTR source")
		}
		if src.port == controlPort && len(q) == 20 && binary.LittleEndian.Uint32(q) == 6 {
			// Linux can immediately reuse a closed QRTR port. Only the NAS
			// service's own DEL_CLIENT notification ends a live binding.
			if service == 3 {
				gone := endpoint{binary.LittleEndian.Uint32(q[4:]), binary.LittleEndian.Uint32(q[8:])}
				m.mu.Lock()
				if i := slices.Index(m.bound[:], gone); i >= 0 {
					m.bound[i] = endpoint{}
				}
				m.mu.Unlock()
			}
			continue
		}
		if src.port >= controlPort {
			return errors.New("not a modem client")
		}
		answer, err := m.request(service, src, q)
		if err != nil {
			return err
		}
		if err = s.send(src, answer); err != nil {
			return err
		}
	}
}

func TestQRTRKernelControlGuest(t *testing.T) {
	cmdline, _ := os.ReadFile("/proc/cmdline")
	mode, _ := os.ReadFile("/mode")
	nics, err := os.ReadDir("/sys/class/net")
	if os.Getenv("HNC_QRTR_GUEST") != "1" || !slices.Contains(strings.Fields(string(cmdline)), "hnc_tc_lab=1") ||
		strings.TrimSpace(string(mode)) != "modem" || err != nil || len(nics) != 1 || nics[0].Name() != "lo" {
		t.Skip("isolated QRTR guest only")
	}
	// Real nameserver and sockets. guestOpen remaps only the addresses
	// of these local fixtures, and rejects non-guest destinations.
	ctx, stop := context.WithTimeout(t.Context(), 50*time.Second)
	defer stop()
	m := controlModem{uim: uimPair}
	var wg sync.WaitGroup
	for id, reg := range map[int]string{
		2:  "0400000002000000010000000000000000000000",
		3:  "0400000003000000010000000000000000000000",
		11: "040000000b000000010000000000000000000000",
	} {
		s := guestServer(t, reg)
		wg.Go(func() {
			if err := m.serve(ctx, id, s); err != nil {
				t.Errorf("fixture service %d: %v", id, err)
				stop()
			}
		})
	}
	t.Cleanup(func() { stop(); wg.Wait() })
	fdCount := func() int {
		files, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		return len(files)
	}
	start := fdCount()
	run := func(job ControlJob, want *guestChange) ControlResult {
		t.Helper()
		m.mu.Lock()
		before := m.writes
		m.refreshed = 0
		m.bound, m.want = [2]endpoint{}, want
		if job.Op == "rf" {
			m.wantRF = job.RF.Client
		} else if job.Op == "serving" {
			m.serving, m.phase, m.wantRF = job.RF.Client, guestStart, job.RF.Client
		} else if job.Source74 != nil {
			m.serving, m.phase, m.wantRF = job.Plan.Client, guestStart, job.Plan.Client
		}
		m.dmsRead, m.uimRead, m.listed = false, 0, false
		m.reads = [2]int{}
		m.mu.Unlock()
		got := control(ctx, guestOpen, job)
		m.mu.Lock()
		defer m.mu.Unlock()
		defer func() { m.serving, m.phase = 0, guestStart }()
		rejected := want != nil && want.fault == "rejected"
		if !got.Valid() || m.want != nil || m.wantRF != 0 || got.Sent != (want != nil) ||
			got.Ack != (want != nil && want.fault != "wrong transaction" && !rejected) || got.Rejected != rejected {
			t.Fatalf("%s dispatch mismatch state=%s sent=%t ack=%t", job.Op, got.State, got.Sent, got.Ack)
		}
		if want == nil && m.writes != before || want != nil && m.writes != before+1 {
			t.Fatal("unexpected SET count")
		}
		if job.Source74 != nil {
			if m.liveFault == "competing lock" && m.refreshed != 3 {
				t.Fatal("concurrent lock was not rechecked")
			}
			if m.phase != guestServingDone || got.RF != nil || got.Serving != nil {
				t.Fatal("incomplete or exposed live recheck")
			}
			if !m.observed() && !(got.NotSent && m.uimRead == 1 && m.liveFault != "") {
				t.Fatal("unexpected UIM or policy check order at dispatch")
			}
		}
		if job.Op == "serving" && (!m.observed() || got.RF != nil || (m.phase == guestPostcheck) != (got.Serving != nil)) {
			t.Fatal("incomplete verification of serving GET")
		}
		if job.Op == "probe" && (got.State != Observed || got.Snapshot == nil || !got.Snapshot.Valid() || !m.observed()) {
			t.Fatalf("missing independent policy readback state=%s", got.State)
		}
		return got
	}
	probe := func() ControlSnapshot {
		t.Helper()
		return *run(ControlJob{Op: "probe"}, nil).Snapshot
	}

	// No actual carrier or subscriber data. The second client starts with
	// fewer bands, and GW primary is on UIM position two.
	lte := func(low string) string { return low + "0000000000000002" + strings.Repeat("00", 22) + "80" }
	nr := func(low, high string) string {
		return "0000000000" + low + strings.Repeat("00", 22) + high + strings.Repeat("00", 30) + "40"
	}
	all := nr("0100000020", "01")
	partial := nr("0100000020", "00")
	n78 := nr("0000000020", "00")
	orig := [2]guestPolicy{
		{lte("05"), all, all, "10010000", "10040002000000"},
		{lte("04"), partial, partial, "10010000", "10040002000000"},
	}
	m.mu.Lock()
	m.subs = orig
	m.mu.Unlock()
	baseline := probe()
	observe := func(client int, snap ControlSnapshot, remap bool) ServingCell {
		t.Helper()
		if remap {
			m.mu.Lock()
			m.remap = "010000000001ffff02" + uimA + uimB
			m.mu.Unlock()
		}
		got := run(ControlJob{Op: "serving", RF: &RFQuery{Base: snap, Client: client}}, nil)
		if remap {
			if got.State != Ambiguous || got.Snapshot != nil || got.Serving != nil {
				t.Fatal("published data after UIM remap")
			}
			m.mu.Lock()
			m.uim = uimPair
			m.mu.Unlock()
			return ServingCell{}
		}
		if got.State != Observed || got.Serving == nil || !got.Snapshot.Same(snap) {
			t.Fatal("missing serving GET verification", got.State)
		}
		return *got.Serving
	}
	nrView := observe(1, baseline, false)
	if nrView.Target == nil || *nrView.Target != (CellInput{78, 630048, 1007, 1}) || nrView.Basis != "sys" {
		t.Fatal("NR read-only observation")
	}
	lteView := observe(2, baseline, false)
	if lteView.Target == nil || *lteView.Target != (CellInput{66, 66536, 0, -1}) || lteView.Basis != "lte" {
		t.Fatal("LTE full-width serving observation")
	}
	observe(1, baseline, true)
	observe(2, baseline, true)
	t.Log("QRTR_LIVE74_SAMPLES_OK")
	if baseline.UIM != [2]int{2, 1} || !baseline.LTEFull {
		t.Fatal("wrong subscription candidates or truncated LTE GET")
	}
	for i, want := range []RFBands{{LTE: []int{}, NR: []int{78}}, {LTE: []int{3}, NR: []int{}}} {
		got := run(ControlJob{Op: "rf", RF: &RFQuery{Base: baseline, Client: i + 1}}, nil)
		if got.State != Observed || got.RF == nil || !slices.Equal(got.RF.LTE, want.LTE) || !slices.Equal(got.RF.NR, want.NR) || !got.Snapshot.Same(baseline) {
			t.Fatal("wrong RF client or mixed bands")
		}
	}
	m.mu.Lock()
	m.remap = "010000000001ffff02" + uimA + uimB
	m.mu.Unlock()
	if got := run(ControlJob{Op: "rf", RF: &RFQuery{Base: baseline, Client: 2}}, nil); got.State != Ambiguous || got.RF != nil || got.Snapshot != nil {
		t.Fatal("returned sample despite UIM change")
	}
	m.mu.Lock()
	m.uim = uimPair
	m.mu.Unlock()
	t.Log("Both bound RF readers isolated; rejected mid-read remap, no SET")
	for _, tc := range []struct {
		client                int
		family                string
		keep                  []int
		cell                  *CellInput
		msg                   uint16
		apply, undo, readback string
		fault                 string
	}{
		{1, "lte", []int{1, 66}, nil, 0x33, "17010000242000" + lte("01"), "17010000242000" + lte("05"), lte("01"), ""},
		{2, "sa", []int{78}, nil, 0x33, "170100002f4000" + n78, "170100002f4000" + partial, n78, ""},
		{1, "nsa", []int{41, 78}, nil, 0x33, "17010000304000" + partial, "17010000304000" + all, partial, ""},
		{2, "lte_pci", nil, &CellInput{66, 66536, 0, -1}, 0xd8, "010700010000e803010010010001", "0101000010010001", "100700010000e8030100", ""},
		{1, "nr_pci", nil, &CellInput{78, 630048, 1007, 1}, 0x10e, "01040000000000104a00" + testCellN78, "01040002000000", "10040000000000114a00" + testCellN78, ""},
		{2, "nr_channel", nil, &CellInput{41, 510030, -1, 1}, 0x10e, "01040001000000110900" + testCellN41, "01040002000000", "10040001000000120900" + testCellN41, "wrong transaction"},
		{1, "sa", []int{78}, nil, 0x33, "170100002f4000" + n78, "", n78, "no effect"},
	} {
		i := tc.client - 1
		after := orig[i]
		switch tc.family {
		case "lte":
			after.lte = tc.readback
		case "sa":
			after.sa = tc.readback
		case "nsa":
			after.nsa = tc.readback
		case "lte_pci":
			after.lteLock = tc.readback
		default:
			after.nrLock = tc.readback
		}
		plan, err := baseline.Plan(tc.client, tc.family, tc.keep, tc.cell)
		if err != nil {
			t.Fatalf("%s plan: %v", tc.family, err)
		}
		record, err := json.Marshal(plan)
		if err != nil || bytes.Contains(record, []byte(`"Channel"`)) || bytes.Contains(record, []byte(`"PCI"`)) {
			t.Fatal("invalid recovery record or cleartext cell target")
		}
		run(ControlJob{Op: "apply", Plan: &plan, Target: tc.cell}, &guestChange{tc.client, tc.msg, tc.apply, after, tc.fault})
		now := probe()
		if tc.fault == "no effect" {
			if plan.Applied(now) || !plan.Original(now) || !now.Same(baseline) {
				t.Fatal("ACK without change reported as applied")
			}
			t.Log("independent readback rejected ACK without effect")
			continue
		}
		if !plan.Applied(now) || !plan.CanRestore(now) || plan.Original(now) {
			t.Fatalf("%s independent policy/peer readback failed", tc.family)
		}
		// Recover after forgetting the request and live target values.
		var recovered ControlPlan
		if json.Unmarshal(record, &recovered) != nil || !recovered.Valid() {
			t.Fatal("recovery plan did not survive serialization")
		}
		run(ControlJob{Op: "restore", Plan: &recovered}, &guestChange{tc.client, tc.msg, tc.undo, orig[i], ""})
		now = probe()
		if !recovered.Original(now) || !now.Same(baseline) {
			t.Fatalf("%s baseline or peer changed", tc.family)
		}
		t.Logf("%s: exact SET, independent readback and recovery; fault=%q", tc.family, tc.fault)
	}
	// The optional LTE path checks the full-width channel and PCI again
	// on the SET socket. An applied lock is observable but cannot grant
	// another manual or live lock. Recovery does not need cell service.
	ltePlan, err := baseline.Plan(2, "lte_pci", nil, lteView.Target)
	if err != nil {
		t.Fatal(err)
	}
	lteJob := ControlJob{Op: "apply", Plan: &ltePlan, Target: lteView.Target, Source74: lteView.Target, Basis74: "lte"}
	m.mu.Lock()
	m.liveFault = "handover"
	m.mu.Unlock()
	if r := run(lteJob, nil); !r.NotSent || r.State != Ambiguous || r.Snapshot != nil {
		t.Fatal("stale LTE PCI accepted")
	}
	m.mu.Lock()
	m.liveFault = ""
	m.mu.Unlock()
	afterLTE := orig[1]
	afterLTE.lteLock = "100700010000e8030100"
	run(lteJob, &guestChange{2, 0xd8, "010700010000e803010010010001", afterLTE, ""})
	nowLTE := probe()
	viewLTE := observe(2, nowLTE, false)
	if !ltePlan.Applied(nowLTE) || viewLTE.Target == nil || *viewLTE.Target != *lteView.Target || viewLTE.Basis != "lte" {
		t.Fatal("applied LTE serving observation")
	}
	if _, err := nowLTE.Plan(2, "lte_pci", nil, viewLTE.Target); err == nil {
		t.Fatal("applied LTE lock granted another lock")
	}
	run(ControlJob{Op: "restore", Plan: &ltePlan}, &guestChange{2, 0xd8, "0101000010010001", orig[1], ""})
	if !probe().Same(baseline) {
		t.Fatal("LTE recovery")
	}
	t.Log("QRTR_LIVE74_LTE_OK")
	// A pending recovery must never clear a third party's replacement
	// target on the same carrier. An ACK-only reply cannot prove release.
	tgt := &CellInput{78, 630048, 1007, 1}
	pending, err := baseline.Plan(1, "nr_pci", nil, tgt)
	if err != nil {
		t.Fatal("could not prepare recovery fixture")
	}
	m.mu.Lock()
	m.subs[0].nrLock = "10040000000000114a000000" + testCellN78[4:] // an external PCI 0
	m.mu.Unlock()
	foreign := probe()
	if foreign.NRKeys[0] == pending.Key || !isKey(foreign.NRKeys[0]) || pending.CanRestore(foreign) {
		t.Fatal("foreign PCI assumed to be owned")
	}
	run(ControlJob{Op: "restore", Plan: &pending}, nil)
	if !probe().Same(foreign) {
		t.Fatal("foreign policy was changed")
	}
	m.mu.Lock()
	m.subs[0].nrLock = ""
	m.mu.Unlock()
	ackOnly := probe()
	if ackOnly.NRKeys[0] != "unknown" || pending.Original(ackOnly) || pending.CanRestore(ackOnly) {
		t.Fatal("ACK-only lock state classified as known")
	}
	if _, err := ackOnly.Plan(1, "nr_pci", nil, tgt); err == nil {
		t.Fatal("ACK-only response enabled a lock")
	}
	t.Log("foreign PCI preserved; ACK-only NR GET did not authorize an operation")

	m.mu.Lock()
	m.liveFault = "conflict"
	m.mu.Unlock()
	conflict := observe(1, ackOnly, false)
	if conflict.Target != nil || conflict.Basis != "" || conflict.Why != "radio" {
		t.Fatal("conflicting system PCI promoted to a target")
	}
	m.mu.Lock()
	m.liveFault = ""
	m.splitService = true
	m.mu.Unlock()
	if split := observe(1, ackOnly, false); split.Target == nil || *split.Target != *tgt || split.Basis != "split" {
		t.Fatal("registered split status not preserved")
	}
	m.mu.Lock()
	m.unknownFamily = true
	m.mu.Unlock()
	observe(1, ackOnly, true)
	// Synthetic GT7-style registration: 2/0/0 status, selected network
	// unknown, PS attached, NR only. No observation authorizes a SET by
	// itself. The separate opt-in is mandatory for a receipt-only baseline.
	for _, trial := range []struct {
		family    string
		pci       int
		set, read string
	}{
		{"nr_channel", -1, "0104000100000011090001209d090001000000", "1004000100000012090001209d090001000000"},
		{"nr_pci", 1007, "01040000000000104a00" + testCellN78, "10040000000000114a00" + testCellN78},
	} {
		first, second := observe(1, ackOnly, false), observe(1, ackOnly, false)
		if first.Target == nil || second.Target == nil || *first.Target != *tgt || *second.Target != *first.Target ||
			first.Basis != "split" || second.Basis != "split" || !ackOnly.CanTryReceiptNR(1) {
			t.Fatal("did not obtain stable split NR observation")
		}
		input := *second.Target
		input.PCI = trial.pci
		if _, err := ackOnly.Plan(1, trial.family, nil, &input); err == nil {
			t.Fatal("ordinary plan accepted receipt-only NR observation")
		}
		if _, err := ackOnly.PlanNR71(1, trial.family, &input, false); err == nil {
			t.Fatal("missing opt-in was accepted")
		}
		p, err := ackOnly.PlanNR71(1, trial.family, &input, true)
		if err != nil || !p.AckTrial71 || p.CanRestore(ackOnly) {
			t.Fatal("bad trial")
		}
		encoded, err := json.Marshal(p)
		if err != nil {
			t.Fatal("failed to serialize recovery plan")
		}
		for _, field := range []string{"Channel", "PCI", "Source74", "Basis74", "Live74", "630048", "987654"} {
			if bytes.Contains(encoded, []byte(field)) {
				t.Fatal("raw radio values in journal")
			}
		}
		job := ControlJob{Op: "apply", Plan: &p, Target: &input, Source74: second.Target, Basis74: second.Basis}
		// Change only the bound pre-SET responses. A handover moves both
		// PCI fields together and keeps the same channel; this must also
		// cancel a channel-only SET, whose wire payload contains no PCI.
		for _, fault := range []string{"conflict", "handover", "changed basis", "detached", "forbidden", "competing lock"} {
			m.mu.Lock()
			m.liveFault = fault
			m.mu.Unlock()
			r := run(job, nil)
			if !r.NotSent || r.State != Ambiguous || r.Snapshot != nil {
				t.Fatalf("%s accepted stale live evidence (%s)", trial.family, fault)
			}
			if fault == "competing lock" {
				foreign := probe()
				if !isKey(foreign.NRKeys[0]) || p.CanRestore(foreign) {
					t.Fatal("competing target lost or claimed by this trial")
				}
				m.mu.Lock()
				m.subs[0].nrLock = "" // reset the synthetic external actor
				m.mu.Unlock()
			}
		}
		m.mu.Lock()
		m.liveFault = ""
		m.remap = "010000000001ffff02" + uimA + uimB
		m.mu.Unlock()
		if r := run(job, nil); !r.NotSent || r.State != Ambiguous || r.Snapshot != nil {
			t.Fatal("UIM changed after live recheck")
		}
		m.mu.Lock()
		m.uim = uimPair
		m.mu.Unlock()
		if !probe().Same(ackOnly) {
			t.Fatal("blocked trial changed a policy")
		}
		t.Log("QRTR_LIVE74_BLOCK_OK", trial.family, "PCI mismatch, handover, basis, PS detach, forbidden, competing lock, UIM remap")

		old := orig[0]
		old.nrLock = ""
		applied := old
		applied.nrLock = trial.read
		if trial.family == "nr_channel" {
			r := run(job, &guestChange{1, 0x10e, trial.set, applied, "rejected"})
			if !r.Rejected || r.State != Denied || !probe().Same(ackOnly) || !probe().Same(ackOnly) {
				t.Fatal("matching negative response or receipt baseline lost")
			}
			t.Log("QRTR_LIVE74_REJECTION_OK")
		}
		run(job, &guestChange{1, 0x10e, trial.set, applied, ""})
		snapshot := probe()
		if !p.Applied(snapshot) || !p.CanRestore(snapshot) || p.Original(snapshot) || snapshot.NRAckOnly[0] || snapshot.NRKeys[0] != p.Key {
			t.Fatal("unexpected NR readback")
		}
		if rv := observe(1, snapshot, false); rv.Target == nil || *rv.Target != *tgt || rv.Basis != "split" {
			t.Fatal("different serving observation")
		}
		var recovered ControlPlan
		if err := json.Unmarshal(encoded, &recovered); err != nil || !recovered.Valid() || !recovered.AckTrial71 {
			t.Fatal("lost trial context")
		}
		wrong := DataRoute{DDS: 2}
		blocked := run(ControlJob{Op: "restore", Plan: &recovered, RestoreRoute: wrong}, nil)
		if !blocked.NotSent || blocked.State != Ambiguous || !probe().Same(snapshot) {
			t.Fatal("wrong DDS cleared trial")
		}
		run(ControlJob{Op: "restore", Plan: &recovered, RestoreRoute: snapshot.DataRoute}, &guestChange{1, 0x10e, "01040002000000", old, ""})
		for i := 0; i < 2; i++ {
			result := probe()
			if !recovered.Original(result) || !result.Same(ackOnly) || !result.NRAckOnly[0] || recovered.CanRestore(result) {
				t.Fatal("failed to recover original receipt observation")
			}
		}
		t.Log("QRTR_LIVE74_TRIAL_OK", trial.family, "exact SET and positive readback, guarded CLEAR, receipt baseline only")
	}
	t.Log("QRTR_LIVE74_SPLIT_OK")

	// First UIM read is still correct. Remap while the two clients
	// are being checked and require a second UIM read before dispatch.
	plan, err := baseline.Plan(1, "sa", []int{78}, nil)
	if err != nil {
		t.Fatal("stale plan fixture")
	}
	m.mu.Lock()
	m.subs = orig
	m.remap = "010000000001ffff02" + uimA + uimB
	m.mu.Unlock()
	if r := run(ControlJob{Op: "apply", Plan: &plan}, nil); r.State != Ambiguous || r.Snapshot != nil {
		t.Fatal("mid-operation UIM remapping not detected")
	}
	if p := probe(); p.UIM != [2]int{1, 2} || p.Profiles != baseline.Profiles {
		t.Fatal("stale plan altered a profile")
	}
	if n := fdCount(); n != start {
		t.Fatalf("FD count %d -> %d", start, n)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// Original six apply/restore pairs plus the no-effect SET, three
	// live apply/restore pairs and a single explicit NAS rejection.
	if m.writes != 20 {
		t.Fatal("unexpected total SET count")
	}
	t.Logf("QRTR_CONTROL_GUEST_OK stale UIM rejected, SETs=%d fd=%d", m.writes, start)
}
