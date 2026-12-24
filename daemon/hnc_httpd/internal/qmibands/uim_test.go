// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

// GW primary points at the second card. GW secondary points at app 1
// on the first card, after the 1x CSIM app. Variable AID lengths exercise
// all three application boundaries without using real card data.
const (
	uimCSIM = "04070000000000" + "0000030a00030a"
	uimUSIM = "02070000000003abcdef" + "0000030a00030a"
	uimSIM  = "01070000000001de" + "0000030a00030a"
	uimA    = "0100030a0002" + uimCSIM + uimUSIM
	uimB    = "0100030a0001" + uimSIM
	uimPair = "000100000100ffff02" + uimA + uimB
)

func TestUIMProvisionedApps(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want [2]int
	}{
		{"reversed", uimPair, [2]int{2, 1}},
		{"direct", "010000000001ffff02" + uimA + uimB, [2]int{1, 2}},
		{"single", "0000ffffffffffff01" + uimB, [2]int{1, 0}},
		{"secondary alone", "ffffffff0001ffff02" + "000000000000" + uimB, [2]int{0, 2}},
		{"present yet unprovisioned", "ffffffffffffffff02" + uimA + uimB, [2]int{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seq := wire(tc.body)
			got, err := parseUIMSlots(seq)
			if err != nil || got != tc.want {
				t.Fatalf("got %v %v, want %v", got, err, tc.want)
			}
			for cut := range seq {
				if slots, err := parseUIMSlots(seq[:cut]); err == nil || slots != [2]int{} {
					t.Fatalf("accepted truncated card status at byte %d", cut)
				}
			}
		})
	}
}

func TestUIMMalformedOrUnready(t *testing.T) {
	for name, body := range map[string]string{
		"extra bytes":       uimPair + "00",
		"card out of range": "000200000100ffff02" + uimA + uimB,
		"app out of range":  "000100000200ffff02" + uimA + uimB,
		"same physical":     "0000ffff0100ffff01" + "0100030a0002" + uimSIM + uimUSIM,
		"third slot":        "000100000100ffff03" + uimA + uimB + "000000000000",
		"present no app":    "000100000100ffff02" + uimA + "0100030a0000",
		"absent":            "000100000100ffff02" + uimA + "0000030a0001" + uimSIM,
		"card error":        "000100000100ffff02" + uimA + "0200030a0601" + uimSIM,
		"1x only":           "0000ffff0001ffff02" + uimA + uimB,
		"not ready":         "000100000100ffff02" + uimA + "0100030a0001" + "0202" + uimUSIM[4:],
		"oversize AID":      "000100000100ffff02" + uimA + "0100030a0001" + "020700000000ff" + uimUSIM[14:],
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := parseUIMSlots(wire(body)); err == nil || got != [2]int{} {
				t.Fatalf("accepted ambiguous card status: %v", got)
			}
		})
	}
}

func uimScript(t *testing.T, fields string) *scriptedSocket {
	s := reply(t, "2f00", fields)
	addr := endpoint{7, 27}
	s.sendQ[0].data = "0a0000000b000000000000000000000000000000"
	s.sendQ[1] = datagram{addr, "0001002f000000"}
	s.recvQ[0].data = "040000000b00000001000000070000001b000000"
	s.recvQ[2].addr = addr
	return s
}

func pollUIM(t *testing.T, ctx context.Context, s *scriptedSocket, want [2]int, failure error) {
	t.Helper()
	got, err := readUIMSlots(ctx, func() (transport, error) { return s, nil }, dmsAddr, nasAddr)
	if !errors.Is(err, failure) || got != want || !s.closed || len(s.sendQ)+len(s.recvQ) != 0 {
		t.Fatalf("got %v %v, want %v %v, closed %v", got, err, want, failure, s.closed)
	}
}

func TestUIMFixedReadAndFrame(t *testing.T) {
	body := tlv(0x10, wire(uimPair))
	pollUIM(t, t.Context(), uimScript(t, "a50400deadbeef"+body), [2]int{2, 1}, nil)
	pollUIM(t, t.Context(), uimScript(t, ""), [2]int{}, errMalformed)
	pollUIM(t, t.Context(), uimScript(t, body+body), [2]int{}, errMalformed)
	wrongID := uimScript(t, body)
	wrongID.wrongID = true
	pollUIM(t, t.Context(), wrongID, [2]int{}, errMalformed)
	otherPeer := uimScript(t, body)
	otherPeer.recvQ[2].addr = nasAddr
	pollUIM(t, t.Context(), otherPeer, [2]int{}, errMalformed)
}

func TestUIMModemMustMatch(t *testing.T) {
	for _, n := range []endpoint{{}, {8, 26}, dmsAddr} {
		if _, err := readUIMSlots(t.Context(), nil, dmsAddr, n); !errors.Is(err, errAmbiguous) {
			t.Fatal("invalid DMS/NAS topology reached UIM lookup")
		}
	}
	for _, adv := range []string{
		"040000000b00000001000000080000001b000000", // other modem
		"040000000b000000010000000700000019000000", // aliases DMS
		"040000000b00000001000000070000001a000000", // aliases NAS
	} {
		s := uimScript(t, "")
		s.sendQ, s.recvQ = s.sendQ[:1], s.recvQ[:2]
		s.recvQ[0].data = adv
		pollUIM(t, t.Context(), s, [2]int{}, errAmbiguous)
	}
	duplicate := uimScript(t, "")
	duplicate.sendQ = duplicate.sendQ[:1]
	duplicate.recvQ = []datagram{duplicate.recvQ[0], duplicate.recvQ[0]}
	pollUIM(t, t.Context(), duplicate, [2]int{}, errAmbiguous)
}

func TestUIMBoundedWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := uimScript(t, "")
		s.recvQ = s.recvQ[:2]
		start := time.Now()
		pollUIM(t, t.Context(), s, [2]int{}, context.DeadlineExceeded)
		if time.Since(start) != time.Second {
			t.Fatal("UIM deadline was not bounded")
		}
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := uimScript(t, tlv(0x10, wire(uimPair)))
	s.cancel = cancel
	pollUIM(t, ctx, s, [2]int{}, context.Canceled)
}
