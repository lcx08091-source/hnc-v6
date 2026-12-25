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
	set("false")
	if c.bridge(ctx, "RF_MAP") != "LOCATION_OFF" {
		t.Fatal("RF helper missing no-location gate")
	}
	off := c.bridge(ctx, "MAP")
	om, ok := parseCardMap(off)
	if off != "TOPOLOGY" && (!ok || om.frame.guard != "OK") {
		t.Fatal("normal map unexpectedly blocked")
	}
	t.Log("RF_MAP off: blocked, ordinary map independent")
	set("true")
	on := c.bridge(ctx, "RF_MAP")
	switch on {
	case "DENIED":
		t.Log("RF_MAP on: guest lacks permission, no RF observation available")
	case "TOPOLOGY":
		if off != "TOPOLOGY" {
			t.Fatal("RF map lost ordinary physical route")
		}
		t.Log("RF_MAP on: guest has no physical topology")
	default:
		m, good := parseCardMap(on)
		if !ok || !good || m.frame.guard != "OK" || !sameCards(om, m) {
			t.Fatal("RF map does not match ordinary guest topology")
		}
		t.Log("RF_MAP on: verified stock route, no modem observation")
	}
}
