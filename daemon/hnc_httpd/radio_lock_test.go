package main

import (
	"context"
	"encoding/json/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

// Exercise the public wire format. The only allowed input remains an empty
// check or an explicit request for cell measurements. Preview picks never
// leave the browser, not even as requests to this read-only endpoint.
func TestRadioLockPreview(t *testing.T) {
	const path = "/api/radio/capabilities"
	s := notifServer621(t)
	h := s.handler()
	calls := 0
	current := radioCapabilities{
		Access:   decodeRadioAccess("HNC-POLICY-1 2 LTE_NR LTE_NR LTE", true),
		Platform: "qualcomm",
	}
	first := decodeRadioBands([]byte(dualFrame(t, false)))
	current.Bands = &first
	s.radioAPI.capabilitiesHook = func(context.Context) radioCapabilities {
		calls++
		return current
	}
	for _, request := range []string{`{"keep":[78]}`, `{"client":0,"family":"sa"}`, `{"lock_preview":{}}`, `{"radio":true,"pci":1}`} {
		w := featureResponse630(h, notifReq621("POST", path, request))
		if w.Code != 400 || calls != 0 {
			t.Fatal("accepted preview input", request, w.Code, calls)
		}
	}
	type preview struct {
		Mode   string `json:"mode"`
		Reason string `json:"reason"`
		Groups []struct {
			Client int    `json:"client"`
			Family string `json:"family"`
			Bands  []int  `json:"bands"`
		} `json:"groups"`
	}
	read := func() *preview {
		t.Helper()
		s.radioAPI.nextCapabilities = time.Time{}
		before := calls
		w := featureResponse630(h, notifReq621("POST", path, "{}"))
		var v struct {
			Caps struct {
				Lock *preview `json:"lock_preview"`
			} `json:"capabilities"`
		}
		if w.Code != 200 || calls != before+1 || json.Unmarshal(w.Body.Bytes(), &v) != nil {
			t.Fatal(w.Code, calls, w.Body)
		}
		for _, field := range []string{"token", "arfcn", "pci", "mask", "sub_id", "target"} {
			if strings.Contains(w.Body.String(), `"`+field+`"`) {
				t.Fatal("unexpected data", field)
			}
		}
		return v.Caps.Lock
	}
	p := read()
	if p == nil || p.Mode != "read_only" || p.Reason != "state_unknown" || len(p.Groups) != 6 {
		t.Fatal("expected two read-only NAS clients", p)
	}
	for i, g := range p.Groups {
		expected := first.LTE
		if g.Family != "lte" {
			expected = first.NR
			if g.Client == 1 {
				expected = []int{1, 3, 5, 8, 28, 41, 77, 78}
			}
		}
		if g.Client != i/3 || g.Family != []string{"lte", "sa", "nsa"}[i%3] || !slices.Equal(g.Bands, expected) {
			t.Fatal("wrong family or subscription", g)
		}
	}
	first.Clients[0].Mode, first.Clients[0].LTELock = "lte", "locked"
	first.Clients[1].Mode = "nr"
	if p = read(); p == nil || p.Reason != "reported_lock" || len(p.Groups) != 2 ||
		p.Groups[0].Family != "lte" || p.Groups[1].Family != "sa" {
		t.Fatal("mode or external restriction lost", p)
	}
	first.Clients[0].Mode, first.Clients[1].Mode = "unknown", "unknown"
	if p = read(); p == nil || len(p.Groups) != 0 {
		t.Fatal("unknown mode must not offer bands", p)
	}
	first.Clients = nil
	if p = read(); p != nil {
		t.Fatal("unbound report", p)
	}
	first = decodeRadioBands([]byte(dualFrame(t, false)))
	current.Access = radioAccess{State: "changed"}
	if p = read(); p != nil {
		t.Fatal("cannot attribute current subscription", p)
	}
}
