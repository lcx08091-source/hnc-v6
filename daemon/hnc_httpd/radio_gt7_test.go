package main

import (
	"context"
	"encoding/json/v2"
	"net/http"
	"slices"
	"strings"
	"testing"

	"hnc_httpd/internal/qmibands"
)

func TestRadioTypedSlots(t *testing.T) {
	for _, test := range []struct {
		raw           string
		slot          int
		first, second bool
	}{
		{"HNC-SLOTS-1 1 LTE_NR LTE_NR\n", 1, true, true},
		{"HNC-SLOTS-1 1 LTE LTE_NR", 1, false, true},
		{"HNC-SLOTS-1 2 NR OTHER", 2, true, false},
		{"HNC-SLOTS-1 2 LTE LTE_NR", 2, false, true},
	} {
		c := radioTrialController{settings: true, token: "old", verifyOffer: true}
		v, handled := c.typedCheck(test.raw, true)
		if !handled || v.State != "readonly" || !v.CanCheck || !v.CanSettings || !v.Known ||
			v.Slot != test.slot || v.Check == nil || !v.Check.Typed || v.NRAllowed != v.Check.Slots[test.slot-1].NR ||
			v.Check.Slots[0].NR != test.first || v.Check.Slots[1].NR != test.second ||
			v.CanVerify || v.CanTrial || v.CanKeep || v.Token != "" || c.token != "" || c.verifyOffer || v.Check.Exact || v.Check.Qualified {
			t.Fatalf("unexpected slots: %+v", v)
		}
	}
	for _, raw := range []string{"HNC-SLOTS-1 0 LTE NR", "HNC-SLOTS-1 02 LTE NR", "HNC-SLOTS-1 2 LTE_NR UNKNOWN",
		"HNC-SLOTS-1 1 LTE LTE\nprivate", "HNC-SLOTS-1 2 1 LTE", "HNC-SLOTS-1 1 LTE_NR", "HNC-POLICY-1 2 NR NR",
		"CALL", "LOCKED", "CHANGED", "DENIED", "UNCONFIRMED", "TIMEOUT", "UNSUPPORTED", ""} {
		for _, ok := range []bool{true, false} {
			c := radioTrialController{settings: true, token: "old", verifyOffer: true}
			v, handled := c.typedCheck(raw, ok)
			if handled == (raw == "UNSUPPORTED" && !ok) || v.Known || v.Check != nil || v.CanTrial || v.CanVerify || v.Token != "" || c.token != "" || c.verifyOffer || strings.Contains(v.Detail, "private") {
				t.Fatalf("invalid slots %q success %v: %+v", raw, ok, v)
			}
		}
	}
}

func dualFrame(t *testing.T, radio bool) string {
	t.Helper()
	d := qmibands.DualReport{Radio: radio, Report: qmibands.Report{Hardware: qmibands.Observed, Policy: qmibands.Observed, LTEPolicy: true, SAPolicy: true, NSAPolicy: true,
		LTE: []int{1, 3, 4, 5, 8, 18, 19, 20, 26, 28, 34, 38, 39, 40, 41, 66}, NR: []int{1, 3, 5, 8, 20, 28, 38, 40, 41, 66, 77, 78}}}
	all := &qmibands.BandSelection{Missing: []int{}}
	for i := range d.Clients {
		nr := all
		if i == 1 {
			nr = &qmibands.BandSelection{Missing: []int{20, 38, 40, 66}}
		}
		c := qmibands.DualClient{Binding: qmibands.Observed, Mode: "lte_nr", LTE: all, SA: nr, NSA: nr, LTELock: "empty", NRLock: "unknown", Cells: qmibands.Unavailable}
		if radio {
			c.Cells = qmibands.Observed
			c.NRServing = true
			if i == 0 {
				n := 1
				c.Neighbors = &n
				c.LTEServing = true
				c.NRServing = false
				c.Mode = "lte"
			}
		}
		d.Clients[i] = c
	}
	if !d.Valid() {
		t.Fatal("invalid test sample")
	}
	b, e := json.Marshal(d)
	if e != nil {
		t.Fatal(e)
	}
	return string(b)
}

func TestRadioDualProtocol(t *testing.T) {
	for _, radio := range []bool{false, true} {
		frame := dualFrame(t, radio)
		r := decodeRadioBands([]byte(frame))
		if r.Radio != radio || len(r.Clients) != 2 || r.Clients[0].SA.Missing == nil || len(r.Clients[0].SA.Missing) != 0 ||
			!slices.Equal(r.Clients[1].NSA.Missing, []int{20, 38, 40, 66}) || (r.Clients[0].Neighbors != nil) != radio || r.Clients[1].NRLock != "unknown" {
			t.Fatal(frame, r)
		}
		for _, bad := range []string{strings.Replace(frame, "[20,38,40,66]", "[20,38,40,67]", 1), strings.Replace(frame, "{", `{"target":123,`, 1), strings.Replace(frame, `"missing":[]`, `"missing":null`, 1)} {
			if d := decodeRadioBands([]byte(bad)); d.Hardware != qmibands.Invalid || d.Clients != nil {
				t.Fatal(bad, d)
			}
		}
	}
	if d := decodeRadioBands([]byte(strings.Replace(dualFrame(t, true), `"radio":true`, `"radio":false`, 1))); d.Clients != nil {
		t.Fatal("leaked cell frame")
	}
}

func TestRadioDualAccessRecheck(t *testing.T) {
	ok := radioAccess{State: "sampled", Slot: 1, User: "LTE_NR"}
	read := func(_ context.Context, _ string, a ...string) (string, error) {
		if a[0] == "ro.hardware" {
			return "qcom", nil
		}
		return "QTI", nil
	}
	sample := decodeRadioBands([]byte(dualFrame(t, true)))
	for _, after := range []radioAccess{ok, {State: "location_off"}, {State: "locked"}, {State: "call"}, {State: "sampled", Slot: 2, User: ok.User}, {State: "sampled", Slot: 1, User: "LTE"}} {
		calls := 0
		r := gatedRadioSnapshot(t.Context(), true, func(context.Context) radioAccess {
			calls++
			if calls == 1 {
				return ok
			}
			return after
		}, read, func(context.Context) radioBandReport { return sample })
		if calls != 2 || (r.Bands != nil) != (after == ok) || (r.Access.State == "sampled") != (after == ok) {
			t.Fatal(after, r)
		}
	}
	deny := func(context.Context) radioAccess { return radioAccess{State: "denied"} }
	gatedRadioSnapshot(t.Context(), true, deny, read, func(context.Context) radioBandReport { t.Fatal("queried modem without authorization"); return sample })
	r := gatedRadioSnapshot(t.Context(), false, func(context.Context) radioAccess { return ok }, read, func(context.Context) radioBandReport { return sample })
	if r.Bands == nil || r.Bands.Hardware != qmibands.Invalid || len(r.Bands.Clients) != 0 {
		t.Fatal("wrong scope", r)
	}
}

func TestRadioDualEndpoint(t *testing.T) {
	s := notifServer621(t)
	h := s.handler()
	const path = "/api/radio/capabilities"
	count := [2]int{}
	hook := func(i int) func(context.Context) radioCapabilities {
		return func(context.Context) radioCapabilities {
			count[i]++
			b := decodeRadioBands([]byte(dualFrame(t, i == 1)))
			return radioCapabilities{Access: radioAccess{State: "sampled", Slot: 1}, Platform: "qualcomm", Bands: &b}
		}
	}
	s.radioAPI.capabilitiesHook = hook(0)
	s.radioAPI.cellCapabilitiesHook = hook(1)
	const cells = `{"radio":true}`
	for _, raw := range []string{`{"radio":null}`, `{"radio":false}`, `{"radio":1}`, `{"radio":"true"}`, `{"radio":true,"slot":1}`, `{"radio":true,"radio":true}`} {
		w := featureResponse630(h, notifReq621("POST", path, raw))
		if w.Code != 400 || count != [2]int{} {
			t.Fatal(raw, w.Code, count)
		}
	}
	req := notifReq621("POST", path, cells)
	req.RemoteAddr = "192.168.1.23:38000"
	// Test both barriers separately. An unauthenticated remote caller stops
	// at the outer auth middleware; the radio handler itself is local-only.
	if w := featureResponse630(h, req); w.Code != 401 || count != [2]int{} {
		t.Fatal(w.Code, count)
	}
	req = notifReq621("POST", path, cells)
	req.RemoteAddr = "192.0.2.1:1234"
	if w := featureResponse630(http.HandlerFunc(s.apiRadioCapabilities), req); w.Code != 403 || count != [2]int{} {
		t.Fatal(w.Code, count)
	}
	for _, raw := range []string{"{}", cells} {
		w := featureResponse630(h, notifReq621("POST", path, raw))
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store, no-cache, must-revalidate, max-age=0" || strings.Contains(w.Body.String(), `"neighbors":1`) != (raw == cells) || !strings.Contains(w.Body.String(), `"missing":[20,38,40,66]`) {
			t.Fatal(w.Code, w.Body)
		}
		if other := featureResponse630(h, notifReq621("POST", path, raw)); other.Code != 429 {
			t.Fatal("no cooldown", other.Code)
		}
	}
	if count != [2]int{1, 1} {
		t.Fatal(count)
	}
}
