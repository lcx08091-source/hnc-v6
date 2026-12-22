// SPDX-License-Identifier: GPL-3.0-only
package qmibands

import (
	"strings"
	"testing"
)

func TestConsistencyRaw(t *testing.T) {
	for _, change := range []bool{false, true} {
		s := append(dualScripts(t, false), dualScripts(t, false)...)
		if change {
			// A reserved bit outside the hardware list changes. A comparison
			// of visible band numbers alone would miss it.
			p := &s[8].recvQ[3].data
			*p = strings.TrimSuffix(*p, "00") + "80"
		}
		n := 0
		v := checkConsistency(t.Context(), func() (transport, error) {
			if n >= len(s) {
				t.Fatal("extra query")
			}
			n++
			return s[n-1], nil
		})
		for _, c := range s {
			if !c.closed || len(c.sendQ)+len(c.recvQ) > 0 {
				t.Fatal("incomplete read or unexpected query")
			}
		}
		want := Observed
		if change {
			want = Ambiguous
		}
		if v[0].Masks != want || v[1].Masks != Observed || v[0].NR != "unknown" || v[0].LTE != "empty" ||
			v[1].LTE != "locked" || v[1].NR != "unlocked" {
			t.Fatalf("unexpected diagnostic classes %+v", v)
		}
	}
}
