//go:build linux || android

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
	"testing"
)

func TestTCBatchCompatErrorsReachCaller(t *testing.T) {
	orig := nlBatchSendAckFn
	t.Cleanup(func() { nlBatchSendAckFn = orig })
	b := buildUpdateLeashUpsertBatch(9, false, 250000, 0x3000000, 0x3000000, pschedDefaultTickUsec)
	off := buildPfifoScaledLeafMsg(rtnlNextSeq(), 9, 0x19990, v6LeashLeafDown, 250000)
	del := buildUpdateLeashRemoveBatch(9, false, 0x3000000, 0x3000000)[0]
	for _, tc := range []struct {
		name     string
		msgs     [][]byte
		causes   []error
		want     error
		wantSent int
		cont     bool
	}{
		{"split second denied", b[2:3], []error{syscall.EINVAL, nil, syscall.EPERM}, syscall.EPERM, 1, false},
		{"split first denied", b[2:3], []error{syscall.EINVAL, syscall.EPERM}, syscall.EPERM, 0, false},
		{"explicit v6 denied", b[3:], []error{syscall.EPERM}, syscall.EPERM, 0, false},
		{"permission not compatibility", b[2:3], []error{syscall.EACCES}, syscall.EACCES, 0, false},
		{"timeout not compatibility", b[1:2], []error{syscall.ETIMEDOUT}, syscall.ETIMEDOUT, 0, false},
		{"all aqm rejected", b[1:2], []error{syscall.ENOENT, syscall.ENOENT, syscall.ENOENT, syscall.EINVAL, syscall.EOPNOTSUPP}, syscall.EOPNOTSUPP, 0, false},
		{"off never enables aqm", [][]byte{off}, []error{syscall.ENOENT}, syscall.ENOENT, 0, false},
		{"delete bad arguments", [][]byte{del}, []error{syscall.EINVAL}, syscall.EINVAL, 0, false},
		{"delete absent", [][]byte{del}, []error{syscall.ENOENT}, nil, 0, false},
		{"partial best effort", b[1:3], []error{syscall.EPERM, nil}, syscall.EPERM, 1, true},
		{"stop failed parent", b[:2], []error{syscall.EINVAL}, syscall.EINVAL, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			nlBatchSendAckFn = func(int, []byte, uint32) error {
				calls++
				if calls > len(tc.causes) {
					return nil
				}
				if err := tc.causes[calls-1]; err != nil {
					return fmt.Errorf("ack: %w", err)
				}
				return nil
			}
			n, err := nlSendBatchWithCompatFallback(-1, tc.msgs, tc.cont)
			if n != tc.wantSent || !errors.Is(err, tc.want) || calls != len(tc.causes) {
				t.Fatalf("acknowledged=%d err=%v calls=%d; want %d %v %d", n, err, calls, tc.wantSent, tc.want, len(tc.causes))
			}
		})
	}
}

func TestTCBatchCompatMalformedStopsBeforeFirstWrite(t *testing.T) {
	orig := nlBatchSendAckFn
	t.Cleanup(func() { nlBatchSendAckFn = orig })
	calls := 0
	nlBatchSendAckFn = func(int, []byte, uint32) error { calls++; return nil }
	b := buildUpdateLeashUpsertBatch(9, false, 250000, 0x3000000, 0x3000000, pschedDefaultTickUsec)
	if _, err := nlSendBatchWithCompatFallback(-1, append(b, []byte{1}), true); err == nil || calls != 0 {
		t.Fatalf("malformed batch sent %d commands err=%v", calls, err)
	}
}

func TestTCBatchCompatPfifoByInterface(t *testing.T) {
	orig := nlBatchSendAckFn
	t.Cleanup(func() { nlBatchSendAckFn = orig })
	got := map[int]uint32{}
	nlBatchSendAckFn = func(_ int, m []byte, _ uint32) error {
		if binary.LittleEndian.Uint16(m[4:]) != rtnlNewQdisc {
			return nil
		}
		a, ok := readTCFilterAttrs(m[36:])
		if !ok {
			t.Fatal("malformed qdisc")
		}
		if rtnlCString(a[rtnlTcaKind]) != "pfifo" {
			return syscall.ENOENT
		}
		got[int(binary.LittleEndian.Uint32(m[20:]))] = a.u32(rtnlTcaOptions)
		return nil
	}
	down := buildUpdateLeashUpsertBatch(9, false, 125000, 0, 0, pschedDefaultTickUsec)
	up := buildUpdateLeashUpsertBatch(10, true, 12500000, 0, 0, pschedDefaultTickUsec)
	n, err := nlSendBatchWithCompatFallback(-1, append(down, up...), false)
	if err != nil || n != 4 || got[9] != 16 || got[10] != 256 {
		t.Fatalf("pfifo by link=%v n=%d err=%v", got, n, err)
	}
}
