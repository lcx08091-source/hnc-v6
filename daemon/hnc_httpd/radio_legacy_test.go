package main

import "testing"

func TestRadioLegacyPreference(t *testing.T) {
	for _, tc := range []struct {
		reply   string
		slot    int
		lte, nr bool
	}{
		{"HNC-PREFERRED-1 1 LTE_NR\n", 1, true, true},
		{"HNC-PREFERRED-1 2 LTE", 2, true, false},
		{"HNC-PREFERRED-1 2 NR", 2, false, true},
		{"HNC-PREFERRED-1 1 OTHER", 1, false, false},
	} {
		c := radioTrialController{settings: true, token: "old", verifyOffer: true}
		v, ok := c.typedCheck(tc.reply, true)
		if !ok || v.State != "readonly" || v.Known || v.Check == nil || v.Check.Preferred == nil || v.Check.Typed || v.Check.Exact || v.Check.Qualified || v.CanTrial || v.CanVerify || v.Token != "" || c.token != "" || c.verifyOffer {
			t.Fatalf("invalid legacy capability: %+v", v)
		}
		if *v.Check.Preferred != (radioSlotPreference{Slot: tc.slot, Known: true, LTE: tc.lte, NR: tc.nr}) {
			t.Fatalf("wrong default preference: %+v", v.Check.Preferred)
		}
		for i, s := range v.Check.Slots {
			if s != (radioSlotPreference{Slot: i + 1}) {
				t.Fatalf("invalid slot %d: %+v", i, s)
			}
		}
	}
	for _, raw := range []string{"HNC-PREFERRED-1 0 LTE", "HNC-PREFERRED-1 2 UNKNOWN", "HNC-PREFERRED-1 2 LTE\nVALUE", "HNC-PREFERRED-1 2 LTE NR", "HNC-PREFERRED-1 01 LTE"} {
		c := radioTrialController{settings: true}
		if v, ok := c.typedCheck(raw, true); !ok || v.Check != nil || v.State != "unavailable" {
			t.Fatalf("accepted %q", raw)
		}
	}
}
