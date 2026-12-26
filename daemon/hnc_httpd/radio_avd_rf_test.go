//go:build android && amd64 && hnc_avd

package main

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Called only behind TestRadioAVDVirtualTrial's positive emulator checks.
// Never sample a modem. Exercise both sides of the optional permission gate
// with the installed DEX, then put the AOSP location switch back as found.
func avdRFPermission(t *testing.T, c *radioTrialController) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 26*time.Second)
	defer cancel()
	location := func(parent context.Context, args ...string) string {
		args = append([]string{"location"}, args...)
		out, err := exec.CommandContext(parent, "/system/bin/cmd", append(args, "--user", "0")...).Output()
		if err != nil {
			return "error"
		}
		return strings.TrimSpace(string(out))
	}
	original := location(ctx, "is-location-enabled")
	if original != "true" && original != "false" {
		t.Fatal("cannot inspect guest location switch")
	}
	defer func() {
		back, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if location(back, "set-location-enabled", original) == "error" || location(back, "is-location-enabled") != original {
			t.Fatal("cannot restore guest location switch")
		}
		t.Log("Guest location switch restored")
	}()
	set := func(want string) {
		if location(ctx, "set-location-enabled", want) == "error" || location(ctx, "is-location-enabled") != want {
			t.Fatal("cannot exercise guest location switch")
		}
	}
	// Observe the real DEX reply and the production parser's decision
	// from the same call. Never substitute a guest value or invoke QMI.
	serving := func() (string, cardMap, string, string) {
		t.Helper()
		var raw string
		called := false
		reader := radioTrialController{bridge: func(parent context.Context, op string) string {
			if called || op != "SERVING_MAP" {
				t.Fatal("unexpected serving bridge request")
			}
			called = true
			raw = c.bridge(parent, op)
			return raw
		}}
		m, rat, why := reader.servingMap(ctx)
		if !called || raw == "" || ctx.Err() != nil {
			t.Fatal("missing serving bridge reply")
		}
		if why != "" && (m != (cardMap{}) || rat != "") {
			t.Fatal("unavailable serving read exposed a route")
		}
		return raw, m, rat, why
	}
	set("false")
	if c.bridge(ctx, "RF_MAP") != "LOCATION_OFF" {
		t.Fatal("RF helper missing no-location gate")
	}
	if raw, _, _, why := serving(); raw != "LOCATION_OFF" || why == "" {
		t.Fatal("serving helper missing no-location gate")
	}
	t.Log("SERVING_MAP off: blocked")
	off := c.bridge(ctx, "MAP")
	om, ok := parseCardMap(off)
	if off != "TOPOLOGY" && (!ok || om.frame.guard != "OK") {
		t.Fatal("normal map unexpectedly blocked")
	}
	t.Log("RF_MAP off: blocked, ordinary map independent")
	set("true")
	on := c.bridge(ctx, "RF_MAP")
	rf, validRF := parseCardMap(on)
	switch on {
	case "DENIED":
		t.Log("RF_MAP on: guest lacks permission, no RF observation available")
	case "TOPOLOGY":
		if off != "TOPOLOGY" {
			t.Fatal("RF map lost ordinary physical route")
		}
		t.Log("RF_MAP on: guest has no physical topology")
	default:
		if !ok || !validRF || rf.frame.guard != "OK" || !sameCards(om, rf) {
			t.Fatal("RF map does not match ordinary guest topology")
		}
		t.Log("RF_MAP on: verified stock route, no modem observation")
	}

	raw, routed, rat, why := serving()
	if !validRF {
		// The stock image can deny location or lack a physical SIM route.
		// Both protected operations must stop at the same gate.
		if raw != on || why == "" {
			t.Fatal("serving gate disagrees with RF map")
		}
		t.Log("SERVING_MAP on: same guest restriction as RF_MAP, no route")
		return
	}
	if raw == "CHANGED" && why != "" {
		t.Log("SERVING_MAP on: guest data role changed, no route")
		return
	}
	k := strings.LastIndexByte(raw, ' ')
	if k < 0 {
		t.Fatal("missing serving data type")
	}
	m, good := parseCardMap(raw[:k])
	if !good || !sameCards(rf, m) {
		t.Fatal("serving map does not match RF topology and policy")
	}
	// These are separate snapshots. Do not assume any particular RAT,
	// an active subscription, or that a reported data type means link UP.
	a, label := m.frame.active, raw[k+1:]
	if a == 0 && label != "NA" {
		t.Fatal("serving data type without an active subscription")
	}
	switch label {
	case "LTE", "NR", "OTHER", "NA", "CHANGED":
	default:
		t.Fatal("invalid serving data type")
	}
	if a == 0 || m.frame.slots[a-1].link != "UP" || label != "LTE" && label != "NR" {
		if why == "" {
			t.Fatal("unconfirmed guest data route accepted")
		}
		t.Log("SERVING_MAP on: valid map, no usable guest data route")
		return
	}
	if why != "" || routed != m || rat != strings.ToLower(label) {
		t.Fatal("serving parser disagrees with the active guest route")
	}
	t.Log("SERVING_MAP on: active guest route verified, no modem observation")
}
