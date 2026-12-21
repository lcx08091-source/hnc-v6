package qmibands

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"syscall"
	"testing"
	"testing/cryptotest"
	"testing/synctest"
	"time"
)

func wire(raw string) []byte {
	b, err := hex.DecodeString(raw)
	if err != nil {
		panic(err)
	}
	return b
}

// Independent little-endian wire examples. The old 64-bit LTE field omits
// B66; the new, deliberately unsorted arrays include n257 and n78.
const (
	foundDMS = "0400000002000000010000000700000019000000"
	foundNAS = "040000000300000001000000070000001a000000"
	endList  = "0400000000000000000000000000000000000000"
	bandsMsg = "02010045002600" + "02040000000000" +
		"1008000100000000000000" + "12070002004200010000" + "130700020001014e0000"
	// Correct TLV lengths are 6 bytes each, including the two-byte count.
	dmsOK = "02010045002400" + "02040000000000" +
		"1008000100000000000000" + "120600020042000100" + "130600020001014e00"
	nasOK = "02010034001200" + "02040000000000" + "1508000100000000000000"
)

var (
	nsAddr  = endpoint{1, 0xfffffffe}
	dmsAddr = endpoint{7, 25}
	nasAddr = endpoint{7, 26}
)

const primaryRequest = "0001004500040001010000"
const secondaryRequest = "0001004500040001010001"

type datagram struct {
	addr endpoint
	data string
}

// Both the scripted and guest servers check every request byte against the
// fixed wire fixture except the nonzero ID, which must be echoed verbatim.
func matchGET(request []byte, fixture string) (uint16, bool) {
	want := wire(fixture)
	size := 7
	if fixture == primaryRequest || fixture == secondaryRequest {
		size = 11
	}
	if len(request) != size || len(want) != size {
		return 0, false
	}
	copy(want[1:3], request[1:3])
	id := binary.LittleEndian.Uint16(request[1:3])
	return id, id != 0 && bytes.Equal(request, want)
}

func replyWithID(fixture string, id uint16) []byte {
	reply := wire(fixture)
	if len(reply) >= 3 {
		binary.LittleEndian.PutUint16(reply[1:3], id)
	}
	return reply
}

type scriptedSocket struct {
	t            *testing.T
	sendQ, recvQ []datagram
	closed       bool
	cancel       context.CancelFunc
	transaction  uint16
	wrongID      bool
}

func (s *scriptedSocket) localNode() uint32 { return 1 }

func (s *scriptedSocket) close() {
	if s.closed {
		s.t.Fatal("double close")
	}
	s.closed = true
}

func (s *scriptedSocket) send(addr endpoint, b []byte) error {
	if s.closed || len(s.sendQ) == 0 || addr != s.sendQ[0].addr {
		s.t.Fatalf("unplanned send to %v: %x", addr, b)
	}
	want := s.sendQ[0].data
	if addr == nsAddr {
		if !bytes.Equal(b, wire(want)) {
			s.t.Fatalf("unexpected lookup: %x", b)
		}
	} else {
		var ok bool
		if s.transaction, ok = matchGET(b, want); !ok {
			s.t.Fatalf("unexpected GET: %x", b)
		}
	}
	s.sendQ = s.sendQ[1:]
	return nil
}

func (s *scriptedSocket) receive(ctx context.Context) (endpoint, []byte, error) {
	if s.closed {
		s.t.Fatal("receive after close")
	}
	if len(s.recvQ) == 0 {
		<-ctx.Done()
		return endpoint{}, nil, ctx.Err()
	}
	next := s.recvQ[0]
	s.recvQ = s.recvQ[1:]
	if len(s.recvQ) == 0 && s.cancel != nil {
		s.cancel()
	}
	if next.addr != nsAddr && s.transaction != 0 {
		id := s.transaction
		if s.wrongID {
			id = id%65535 + 1
		}
		return next.addr, replyWithID(next.data, id), nil
	}
	return next.addr, wire(next.data), nil
}

func dmsOnly(t *testing.T) *scriptedSocket {
	return &scriptedSocket{t: t,
		sendQ: []datagram{{nsAddr, "0a00000002000000000000000000000000000000"}, {dmsAddr, "00010045000000"}},
		recvQ: []datagram{{nsAddr, foundDMS}, {nsAddr, endList}, {dmsAddr, dmsOK}},
	}
}

func nasOnly(t *testing.T) *scriptedSocket {
	return &scriptedSocket{t: t,
		sendQ: []datagram{{nsAddr, "0a00000003000000000000000000000000000000"}, {nasAddr, "00010034000000"}},
		recvQ: []datagram{{nsAddr, foundNAS}, {nsAddr, endList}, {nasAddr, nasOK}},
	}
}

func runScript(t *testing.T, ctx context.Context, scripts ...*scriptedSocket) Report {
	t.Helper()
	i := 0
	ret := inspect(ctx, func() (transport, error) {
		if i >= len(scripts) || i > 0 && !scripts[i-1].closed {
			t.Fatal("unexpected open or retained previous descriptor")
		}
		i++
		return scripts[i-1], nil
	})
	for _, s := range scripts {
		if !s.closed || len(s.sendQ) != 0 || len(s.recvQ) != 0 {
			t.Fatalf("incomplete exchange %+v", s)
		}
	}
	return ret
}

func TestReadOnlyCommandsUniqueSameNode(t *testing.T) {
	got := runScript(t, t.Context(), dmsOnly(t), nasOnly(t))
	if got.Hardware != Observed || !slices.Equal(got.LTE, []int{1, 66}) || !slices.Equal(got.NR, []int{78, 257}) ||
		got.Policy != Observed || !got.LTEPolicy || got.SAPolicy || got.NSAPolicy {
		t.Fatalf("wrong bands or role: %+v", got)
	}
	nasSock := nasOnly(t)
	nasSock.sendQ = nasSock.sendQ[:1]
	nasSock.recvQ = []datagram{{nsAddr, "040000000300000001000000080000001a000000"}}
	got = runScript(t, t.Context(), dmsOnly(t), nasSock)
	if got.Hardware != Observed || got.Policy != Ambiguous || got.LTEPolicy || got.SAPolicy || got.NSAPolicy {
		t.Fatalf("mixed modem nodes: %+v", got)
	}
}

func TestRejectUnknownDestinations(t *testing.T) {
	for _, tc := range []struct {
		name    string
		packets []datagram
		want    State
	}{
		{"not found", []datagram{{nsAddr, endList}}, Missing},
		{"local server", []datagram{{nsAddr, "0400000002000000010000000100000019000000"}}, Ambiguous},
		{"multiple DMS", []datagram{{nsAddr, foundDMS}, {nsAddr, "040000000200000002000000070000001d000000"}}, Ambiguous},
		{"different service", []datagram{{nsAddr, foundNAS}}, Invalid},
		{"wrong source", []datagram{{dmsAddr, foundDMS}}, Invalid},
		{"reserved port", []datagram{{nsAddr, "04000000020000000100000007000000feffffff"}}, Invalid},
		{"broadcast", []datagram{{nsAddr, "040000000200000001000000ffffffff19000000"}}, Invalid},
		{"truncation", []datagram{{nsAddr, foundDMS[:32]}}, Invalid},
		{"removed", []datagram{{nsAddr, foundDMS}, {nsAddr, "0500000002000000010000000700000019000000"}}, Invalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := dmsOnly(t)
			s.sendQ = s.sendQ[:1]
			s.recvQ = tc.packets
			got := runScript(t, t.Context(), s)
			if got.Hardware != tc.want || got.Policy != Unavailable || len(got.LTE)+len(got.NR) != 0 {
				t.Fatalf("accepted incomplete service %+v", got)
			}
		})
	}
	for _, id := range []uint32{9, nas} {
		if _, _, err := readService(t.Context(), nil, id, endpoint{}); !errors.Is(err, errMalformed) {
			t.Fatal("unplanned service or NAS without a prior DMS permitted")
		}
	}
}

func TestRejectControlAliasesAndReusedPort(t *testing.T) {
	for _, tc := range []struct {
		name, dmsNotice, nasNotice string
		want                       State
	}{
		{"DMS v2 control", "04000000020000000100000007000000feff0000", "", Invalid},
		{"DMS legacy control", "04000000020000000100000007000000ffff0000", "", Invalid},
		{"NAS v2 control", "", "04000000030000000100000007000000feff0000", Invalid},
		{"NAS legacy control", "", "04000000030000000100000007000000ffff0000", Invalid},
		{"NAS on previous DMS port", "", "0400000003000000010000000700000019000000", Ambiguous},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, notice := dmsOnly(t), tc.dmsNotice
			var scripts []*scriptedSocket
			if tc.nasNotice != "" {
				scripts = append(scripts, s)
				s, notice = nasOnly(t), tc.nasNotice
			}
			s.sendQ = s.sendQ[:1] // Only the name lookup is allowed.
			s.recvQ = []datagram{{nsAddr, notice}}
			got := runScript(t, t.Context(), append(scripts, s)...)
			if tc.dmsNotice != "" {
				if got.Hardware != tc.want || got.Policy != Unavailable {
					t.Fatal(got)
				}
			} else if got.Hardware != Observed || got.Policy != tc.want || got.LTEPolicy || got.SAPolicy || got.NSAPolicy {
				t.Fatal(got)
			}
		})
	}
}

type lateListing struct{ *scriptedSocket }

func (s lateListing) receive(ctx context.Context) (endpoint, []byte, error) {
	// The final 80 ms socket receive can return after the context expired.
	time.Sleep(3010 * time.Millisecond)
	return s.scriptedSocket.receive(ctx)
}

func TestLateLookup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := dmsOnly(t)
		s.sendQ = s.sendQ[:1]
		s.recvQ = []datagram{{nsAddr, endList}}
		got := inspect(t.Context(), func() (transport, error) { return lateListing{s}, nil })
		if !s.closed || got.Hardware != Timeout || got.Policy != Unavailable {
			t.Errorf("expired listing reported as a service result: %+v", got)
		}
	})
}

func TestCancelledOpen(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := &scriptedSocket{t: t}
	got := inspect(ctx, func() (transport, error) {
		cancel()
		return s, nil
	})
	if !s.closed || got.Hardware != Unavailable || got.Policy != Unavailable {
		t.Fatal(got)
	}
}

func TestFreshTransactionPerRequest(t *testing.T) {
	// Reproducible entropy for the scripted peers only. A single pair of
	// random 16-bit transactions can collide, so do not require uniqueness.
	cryptotest.SetGlobalRandom(t, 630)
	dmsIDs, nasIDs := map[uint16]bool{}, map[uint16]bool{}
	for range 5 {
		d, n := dmsOnly(t), nasOnly(t)
		if r := runScript(t, t.Context(), d, n); r.Hardware != Observed || r.Policy != Observed {
			t.Fatal(r)
		}
		dmsIDs[d.transaction], nasIDs[n.transaction] = true, true
	}
	if dmsIDs[0] || nasIDs[0] || len(dmsIDs) < 2 || len(nasIDs) < 2 {
		t.Fatal("zero or fixed transaction ID")
	}
}

func TestTransactionCorrelation(t *testing.T) {
	// Fixed success and mismatch cases do not use the simulated echo path.
	for _, c := range []struct {
		packet string
		msg    uint16
	}{
		{dmsOK, getBands}, {nasOK, getPolicy},
	} {
		if _, err := response(wire(c.packet), c.msg, 1); err != nil {
			t.Fatal(err)
		}
		if _, err := response(wire(c.packet), c.msg, 2); !errors.Is(err, errMalformed) {
			t.Fatal("stale transaction accepted")
		}
		if _, err := response(wire("020000"+c.packet[6:]), c.msg, 0); !errors.Is(err, errMalformed) {
			t.Fatal("zero transaction accepted")
		}
		if _, err := response(wire("023412"+c.packet[6:]), c.msg, 0x1234); err != nil {
			t.Fatalf("16-bit little-endian ID: %v", err)
		}
	}
	d := dmsOnly(t)
	d.wrongID = true
	if got := runScript(t, t.Context(), d); got.Hardware != Invalid || got.Policy != Unavailable || len(got.LTE)+len(got.NR) != 0 {
		t.Fatal("wrong DMS transaction accepted", got)
	}
	n := nasOnly(t)
	n.wrongID = true
	if got := runScript(t, t.Context(), dmsOnly(t), n); got.Hardware != Observed || got.Policy != Invalid || got.LTEPolicy {
		t.Fatal("wrong NAS transaction accepted", got)
	}
}

func TestReplyChecks(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply datagram
		want  State
	}{
		{"source", datagram{nasAddr, dmsOK}, Invalid},
		{"indication", datagram{dmsAddr, "04" + dmsOK[2:]}, Invalid},
		{"wrong id", datagram{dmsAddr, nasOK}, Invalid},
		{"overlong", datagram{dmsAddr, dmsOK + "00"}, Invalid},
		{"bad length", datagram{dmsAddr, bandsMsg}, Invalid},
		{"truncated TLV", datagram{dmsAddr, "02010045000b000204000000000013030002"}, Invalid},
		{"duplicate TLV", datagram{dmsAddr, "02010045000e000204000000000002040000000000"}, Invalid},
		{"no status", datagram{dmsAddr, "0201004500070012040001000100"}, Invalid},
		{"no bands", datagram{dmsAddr, "0201004500070002040000000000"}, Missing},
		{"refused", datagram{dmsAddr, "0201004500070002040001004700"}, Unavailable},
		{"exhausted", datagram{dmsAddr, "0201004500070002040001000500"}, Busy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := dmsOnly(t)
			s.recvQ[2] = tc.reply
			got := runScript(t, t.Context(), s)
			if got.Hardware != tc.want || got.Policy != Unavailable || len(got.LTE)+len(got.NR) != 0 {
				t.Fatalf("wrong rejection: %+v", got)
			}
		})
	}
}

func TestFailureAndCancellation(t *testing.T) {
	for err, want := range map[error]State{syscall.EACCES: Denied, syscall.EPERM: Denied, syscall.EPROTONOSUPPORT: Missing, syscall.EAFNOSUPPORT: Missing, syscall.ENOMEM: Unavailable} {
		r := inspect(t.Context(), func() (transport, error) { return nil, err })
		if r.Hardware != want || r.Policy != Unavailable {
			t.Fatalf("%v: %+v", err, r)
		}
	}
	synctest.Test(t, func(t *testing.T) {
		s := nasOnly(t)
		s.recvQ = s.recvQ[:2]
		start := time.Now()
		got := runScript(t, t.Context(), dmsOnly(t), s)
		if got.Hardware != Observed || got.Policy != Timeout || time.Since(start) != 3*time.Second {
			t.Fatalf("timeout: %+v after %v", got, time.Since(start))
		}
	})
	for _, n := range []int{0, 2, 3} {
		ctx, cancel := context.WithCancel(t.Context())
		if n == 0 {
			cancel()
			if got := runScript(t, ctx); got.Hardware != Unavailable {
				t.Fatalf("canceled %+v", got)
			}
			continue
		}
		s := dmsOnly(t)
		s.recvQ, s.sendQ, s.cancel = s.recvQ[:n], s.sendQ[:n-1], cancel
		got := runScript(t, ctx, s)
		cancel()
		if got.Hardware != Unavailable || len(got.LTE)+len(got.NR) > 0 {
			t.Fatalf("canceled at %d: %+v", n, got)
		}
	}
}

func TestKnownMasksAndInvalidBands(t *testing.T) {
	lte, nr, err := readHardware(map[byte][]byte{0x10: wire("01c0300000040080")})
	if err != nil || !slices.Equal(lte, []int{1, 21, 43}) || len(nr) != 0 {
		t.Errorf("reserved legacy mask bits turned into bands: %v %v %v", lte, nr, err)
	}
	for _, bad := range []string{"", "0100", "01000000", "01000102", "02004e004e00", "0100ffff"} {
		if _, _, err := readHardware(map[byte][]byte{0x13: wire(bad)}); !errors.Is(err, errMalformed) {
			t.Errorf("accepted malformed band array %q", bad)
		}
	}
	nonzero := make([]byte, 64)
	nonzero[9] = 1 << 5
	for _, id := range []byte{0x2c, 0x2d} {
		a, b, c, err := readPolicy(map[byte][]byte{0x15: wire("0100000000000000"), 0x23: make([]byte, 32), id: nonzero})
		if err != nil || a || b != (id == 0x2c) || c != (id == 0x2d) {
			t.Errorf("wrong role or stale LTE preference: %t %t %t %v", a, b, c, err)
		}
		if _, _, _, err := readPolicy(map[byte][]byte{id: nonzero[:32]}); !errors.Is(err, errMalformed) {
			t.Fatal("truncated NR policy accepted")
		}
	}
}

func FuzzBandReplies(f *testing.F) {
	for _, s := range []string{dmsOK, nasOK, bandsMsg, foundDMS, "", "0201004500070002040001000500"} {
		f.Add(wire(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, msg := range []uint16{getBands, getPolicy} {
			v, err := response(data, msg, 1)
			if err != nil {
				continue
			}
			lte, nr, e := readHardware(v)
			if e == nil && (len(lte)+len(nr) == 0 || !slices.IsSorted(lte) || !slices.IsSorted(nr)) {
				t.Fatal("empty or unordered hardware success")
			}
			a, b, c, e := readPolicy(v)
			if e == nil && !a && !b && !c {
				t.Fatal("empty preference success")
			}
		}
	})
}
