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
	writes          int
	wantRF          int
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
	badTX := false
	switch {
	case service == 2 && msg == 0x45 && len(data) == 0:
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
		// 0x1e, 0x31/33/34, 0x45, 0xd7/d8, 0x10e/f and 0x15a.
		mask := make([]byte, 46)
		mask[0], mask[5], mask[8], mask[10] = 44, 0x40, 0x1a, 0x20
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
		switch {
		case msg == 0x31 && len(data) == 0:
			if m.wantRF != client || m.want != nil || m.uimRead != 1 || m.reads != [2]int{7, 7} {
				return nil, errors.New("unexpected, unverified or cross-client RF GET")
			}
			m.wantRF = 0
			// Distinct class numbers; the channel bytes must not be exposed.
			fields = "110800010c0d01aabbccdd"
			if client == 2 {
				fields = "01060001087a00aabb"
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
			if w == nil || !m.observed() || w.client != client || w.msg != msg || !bytes.Equal(data, wire(w.payload)) {
				return nil, fmt.Errorf("unauthorized, duplicate or mismatched NAS request msg=%04x", msg)
			}
			m.want = nil // a second SET in the same invocation is a failure
			m.writes++
			if w.fault != "no effect" {
				m.subs[i] = w.after
			}
			badTX = w.fault == "wrong transaction"
		}
	}
	ans := append([]byte{2, q[1], q[2], q[3], q[4], 0, 0, 2, 4, 0, 0, 0, 0, 0}, wire(fields)...)
	le.PutUint16(ans[5:], uint16(len(ans)-7))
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
		m.bound, m.want = [2]endpoint{}, want
		if job.Op == "rf" {
			m.wantRF = job.RF.Client
		}
		m.dmsRead, m.uimRead, m.listed = false, 0, false
		m.reads = [2]int{}
		m.mu.Unlock()
		got := control(ctx, guestOpen, job)
		m.mu.Lock()
		defer m.mu.Unlock()
		if !got.Valid() || m.want != nil || m.wantRF != 0 || got.Sent != (want != nil) || got.Ack != (want != nil && want.fault != "wrong transaction") {
			t.Fatalf("%s dispatch mismatch state=%s sent=%t ack=%t", job.Op, got.State, got.Sent, got.Ack)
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
	t.Logf("QRTR_CONTROL_GUEST_OK stale UIM rejected, SETs=%d fd=%d", m.writes, start)
}
