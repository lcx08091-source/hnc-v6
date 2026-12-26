// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"syscall"
	"testing"
)

func TestNegative71OnlyFramedSetRefusals(t *testing.T) {
	for _, tc := range []struct {
		payload string
		want    bool
		err     error
	}{
		{"00000000", false, nil},
		{"01004700", true, errRejected},
		{"01000500", true, errBusy},
		{"01005200", true, syscall.EACCES},
		{"01000000", false, errMalformed},
		{"00005200", false, errMalformed},
		{"04000100", false, errMalformed},
	} {
		b := wire("0201000e010700020400" + tc.payload)
		rejected := true
		_, err := decodeReply71(b, 0x10e, 1, &rejected)
		if err != tc.err || rejected != tc.want {
			t.Fatal("negative SET", tc.payload)
		}
		_, err = decodeReply71(b, 0x10e, 2, &rejected)
		if err == nil || rejected {
			t.Fatal("transaction mismatch treated as refusal")
		}
	}
}

func TestControlRejectsContradictoryProof(t *testing.T) {
	rejected := true
	// A valid negative result with an opaque extra field cannot retire
	// a pending recovery as a confirmed refusal.
	if _, err := decodeReply71(wire("0201000e010a0002040001005200ff0000"), 0x10e, 1, &rejected); err != errMalformed || rejected {
		t.Fatal("unrecognised negative response accepted")
	}
	base := controlFixture(t)
	for _, bad := range []ControlResult{
		{State: Observed, Sent: true, Ack: true, Rejected: true, Snapshot: &base},
		{State: Denied, Rejected: true, Snapshot: &base},
		{State: Timeout, Sent: true, Rejected: true, Snapshot: &base},
		{State: Invalid, Sent: true, Rejected: true, Snapshot: &base},
		{State: Unavailable, Sent: true, Rejected: true},
	} {
		if bad.Valid() {
			t.Fatal("contradictory SET proof accepted")
		}
	}
}
