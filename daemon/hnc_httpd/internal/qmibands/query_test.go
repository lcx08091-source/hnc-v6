package qmibands

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"syscall"
	"testing"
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

type datagram struct {
	addr endpoint
	data string
}

type scriptedSocket struct {
	t            *testing.T
	sendQ, recvQ []datagram
	closed       bool
	cancel       context.CancelFunc
}

func (s *scriptedSocket) localNode() uint32 { return 1 }

func (s *scriptedSocket) close() {
	if s.closed {
		s.t.Fatal("double close")
	}
	s.closed = true
}

func (s *scriptedSocket) send(addr endpoint, b []byte) error {
	if s.closed || len(s.sendQ) == 0 || addr != s.sendQ[0].addr || !bytes.Equal(b, wire(s.sendQ[0].data)) {
		s.t.Fatalf("unplanned send to %v: %x", addr, b)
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
	if _, _, err := readService(t.Context(), nil, 9, 0, false); !errors.Is(err, errMalformed) {
		t.Fatal("unplanned service permitted")
	}
}

func TestReplyChecks(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply datagram
		want  State
	}{
		{"source", datagram{nasAddr, dmsOK}, Invalid},
		{"transaction", datagram{dmsAddr, "020200" + dmsOK[6:]}, Invalid},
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
			v, err := response(data, msg)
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
