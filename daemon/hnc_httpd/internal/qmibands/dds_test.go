// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"context"
	"errors"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

func ddsScript(t *testing.T, fields string) *scriptedSocket {
	s := reply(t, "4f00", fields)
	addr := endpoint{7, 28}
	s.sendQ[0].data = "0a0000002a000000000000000000000000000000"
	s.sendQ[1] = datagram{addr, "0001004f000000"}
	s.recvQ[0].data = "040000002a00000001000000070000001c000000"
	s.recvQ[2].addr = addr
	return s
}

func pollDDS(t *testing.T, ctx context.Context, s *scriptedSocket, want int, kind string, failure error) {
	t.Helper()
	got, mode, err := readDDS(ctx, func() (transport, error) { return s, nil }, dmsAddr, nasAddr)
	if !errors.Is(err, failure) || got != want || mode != kind || !s.closed || len(s.sendQ)+len(s.recvQ) != 0 {
		t.Fatalf("got %d %s %v, want %d %s %v, closed %v", got, mode, err, want, kind, failure, s.closed)
	}
}

func TestDDSCurrent(t *testing.T) {
	const primary = "10040001000000"
	const secondary = "10040002000000"
	const permanent = "11040000000000"
	const temporary = "11040001000000"
	for _, tc := range []struct {
		name, fields string
		client       int
		kind         string
		failure      error
	}{
		{"primary", primary + permanent, 1, "permanent", nil},
		{"secondary", temporary + secondary, 2, "temporary", nil},
		{"older firmware", secondary, 2, "unknown", nil},
		{"unrelated extension", primary + "f00400deadbeef", 1, "unknown", nil},
		{"no current DDS", "", 0, "unknown", nil},
		{"orphan switch type", permanent, 0, "unknown", errMalformed},
		{"unrecognized without DDS", "f0010000", 0, "unknown", errMalformed},
		{"zero", "10040000000000", 0, "unknown", errAmbiguous},
		{"tertiary", "10040003000000", 0, "unknown", errAmbiguous},
		{"upper bytes", "10040001000001", 0, "unknown", errAmbiguous},
		{"truncated", "100300010000", 0, "unknown", errMalformed},
		{"repeated", primary + secondary, 0, "unknown", errMalformed},
		{"unknown switch type", primary + "11040002000000", 0, "unknown", errMalformed},
		{"short switch type", primary + "11010001", 0, "unknown", errMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pollDDS(t, t.Context(), ddsScript(t, tc.fields), tc.client, tc.kind, tc.failure)
		})
	}
}

func TestDDSFallbackOnlyForExplicitAbsence(t *testing.T) {
	s := ddsScript(t, "")
	s.sendQ, s.recvQ = s.sendQ[:1], s.recvQ[1:2]
	pollDDS(t, t.Context(), s, 0, "unknown", nil)
	for _, tc := range []struct {
		result  string
		failure error
	}{
		{"01005e00", nil}, // QMI_ERR_NOT_SUPPORTED
		{"01004700", errRejected},
		{"00005e00", errRejected},
		{"01000500", errBusy},
		{"01005200", syscall.EACCES},
	} {
		s = ddsScript(t, "")
		s.recvQ[2].data = "0201004f000700020400" + tc.result
		pollDDS(t, t.Context(), s, 0, "unknown", tc.failure)
	}
	s = ddsScript(t, "")
	s.recvQ[2].data = "0201004f000e0002040001005e0010040001000000"
	pollDDS(t, t.Context(), s, 0, "unknown", errRejected)
	s = ddsScript(t, "")
	s.recvQ[2].data = "0201004f00070002040001005e00"
	s.wrongID = true
	pollDDS(t, t.Context(), s, 0, "unknown", errMalformed)
}

func TestDDSRequiresUniqueSameModem(t *testing.T) {
	for _, n := range []endpoint{{}, {8, 26}, dmsAddr} {
		if _, _, err := readDDS(t.Context(), nil, dmsAddr, n); !errors.Is(err, errAmbiguous) {
			t.Fatal("invalid DMS/NAS topology reached DSD lookup")
		}
	}
	for _, adv := range []string{
		"040000002a00000001000000080000001c000000", // different node
		"040000002a000000010000000700000019000000", // DMS peer
		"040000002a00000001000000070000001a000000", // NAS peer
	} {
		s := ddsScript(t, "")
		s.sendQ, s.recvQ = s.sendQ[:1], s.recvQ[:2]
		s.recvQ[0].data = adv
		pollDDS(t, t.Context(), s, 0, "unknown", errAmbiguous)
	}
	s := ddsScript(t, "")
	s.sendQ, s.recvQ = s.sendQ[:1], []datagram{s.recvQ[0], s.recvQ[0]}
	pollDDS(t, t.Context(), s, 0, "unknown", errAmbiguous)
	s = ddsScript(t, "10040001000000")
	s.recvQ[2].addr = nasAddr
	pollDDS(t, t.Context(), s, 0, "unknown", errMalformed)
}

func TestDDSBoundedWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := ddsScript(t, "")
		s.recvQ = s.recvQ[:2]
		start := time.Now()
		pollDDS(t, t.Context(), s, 0, "unknown", context.DeadlineExceeded)
		if time.Since(start) != time.Second {
			t.Fatal("DSD deadline was not bounded")
		}
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := ddsScript(t, "10040001000000")
	s.cancel = cancel
	pollDDS(t, ctx, s, 0, "unknown", context.Canceled)
}
