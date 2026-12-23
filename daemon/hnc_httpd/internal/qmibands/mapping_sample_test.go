//go:build hnc_trial_lab

// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestMappingRealDecoder(t *testing.T) {
	read := func(change string) (MappingSample, bool) {
		s := dualScripts(t, true)
		// Override the synthetic secondary lock with an empty list.
		s[4].recvQ[6].data = reply(t, "d700", "10010000").recvQ[2].data
		switch change {
		case "disabled", "partial", "malformed":
			m := make([]byte, 32)
			m[0] = 1
			policy := "1102001000" + tlv(0x23, m)
			if change == "partial" {
				policy = "1102005000" + tlv(0x23, m)
			}
			if change == "malformed" {
				policy += tlv(0x2d, []byte{1})
			}
			s[4].recvQ[3].data = reply(t, "3400", policy).recvQ[2].data
		case "locked":
			s[3].recvQ[6].data = reply(t, "d700", "1005000101003412").recvQ[2].data
		case "absent":
			s[3].recvQ[4].data = reply(t, "4300", "").recvQ[2].data
		case "reserved":
			v := &s[4].recvQ[3].data
			*v = strings.TrimSuffix(*v, "00") + "80"
		}
		n := 0
		result, ok := sampleMapping(t.Context(), func() (transport, error) { n++; return s[n-1], nil })
		for _, c := range s {
			if !c.closed || len(c.sendQ)+len(c.recvQ) > 0 {
				t.Fatal("unexpected exchange")
			}
		}
		return result, ok
	}
	orig, ok := read("")
	if !ok || orig.Clients[0].Service != "nr" || orig.Clients[1].Service != "lte" || !orig.SamePolicy(orig) {
		t.Fatal("missing client sample")
	}
	if got, e := json.Marshal(orig); e != nil || string(got) != "{}" || fmt.Sprintf("%+v", orig) != "[private sample]" {
		t.Fatal("private sample leaked")
	}
	if mid, ok := read("disabled"); !ok || mid.Clients[1].Mode != "lte" || mid.Complete() || mid.SamePolicy(mid) || mid.SamePolicy(orig) {
		t.Fatal("disabled NR cannot prove restoration")
	}
	for _, change := range []string{"locked", "absent", "partial", "malformed"} {
		if _, ok := read(change); ok {
			t.Fatal(change)
		}
	}
	other, ok := read("reserved")
	if !ok || orig.SamePolicy(other) {
		t.Fatal("hidden bit drift")
	}
}
