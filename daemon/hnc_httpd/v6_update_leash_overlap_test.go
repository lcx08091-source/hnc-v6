package main

import (
	"strings"
	"testing"
	"time"
)

func TestLeashSharedEndpointBypassLeavesOtherAddresses(t *testing.T) {
	srv, _, _ := newV6TestMux(t)
	e := srv.v6State().leash
	var v4 string
	e.applyDataplaneFn = func(string, uint32, int) error { return nil }
	e.removeNativeFn = func(string, uint32) error { return nil }
	e.mangleApplyFn = func(is6 bool, text string) error {
		if !is6 {
			v4 = text
		}
		return nil
	}
	first := leashSample620()
	exempt := first
	exempt.FlowKey, exempt.DstHost = "bypass", "swcdn.apple.com"
	other := first
	other.FlowKey, other.MAC, other.SrcIP = "other", "02:00:00:00:00:03", "192.168.43.3"
	sibling := first
	sibling.FlowKey, sibling.SrcIP, sibling.DstHost = "sibling", "192.168.43.4", "au.download.windowsupdate.com"
	fl := []UpdateFlowInput{first, exempt, other, sibling}
	now := time.Now()
	sessions := e.ObserveFlows(now, fl)
	if len(sessions) != 4 || e.summary()["applied_count"] != 4 {
		t.Fatalf("setup: %+v", e.summary())
	}
	e.mu.Lock()
	for _, s := range sessions {
		if s.DstHost == exempt.DstHost {
			e.bypassedSet[s.SessionKey] = true
		}
	}
	e.mu.Unlock()
	for _, offset := range []time.Duration{time.Second, 1500 * time.Millisecond} {
		e.ObserveFlows(now.Add(offset), fl)
		state := e.summary()
		if state["dataplane_status"] != "partial" || state["applied_count"] != 2 || state["unapplied_count"] != 1 ||
			!strings.Contains(state["dataplane_error"].(string), "地址对") || strings.Contains(v4, first.SrcIP+"/32") {
			t.Fatalf("bypass of a shared endpoint was ignored: %+v\n%s", state, v4)
		}
		for _, keep := range []UpdateFlowInput{sibling, other} {
			if !strings.Contains(v4, "-s "+keep.SrcIP+"/32 -m mac --mac-source "+keep.MAC+" -d "+keep.DstIP+"/32") ||
				!strings.Contains(v4, "-s "+keep.DstIP+"/32 -d "+keep.SrcIP+"/32") {
				t.Fatalf("sibling lost or widened: %+v\n%s", keep, v4)
			}
		}
	}
	first.DstIP = "13.107.4.73"
	fl[0] = first
	e.ObserveFlows(now.Add(2*time.Second), fl)
	if state := e.summary(); state["applied_count"] != 3 || state["unapplied_count"] != 0 || state["dataplane_status"] != "applied" ||
		!strings.Contains(v4, "-s "+first.DstIP+"/32 -d "+first.SrcIP+"/32") {
		t.Fatalf("distinct endpoint did not recover: %+v\n%s", state, v4)
	}
}

func TestLeashOwnsOnlyExactForwardEndpoints(t *testing.T) {
	const mark = " -j MARK --set-xmark 0x3000000/0x3000000"
	const mac = "-m mac --mac-source 02:5a:00:00:00:05"
	for _, x := range []struct {
		row  string
		want bool
	}{
		{mac + " -d 198.18.0.1/32", true},
		{"-s 198.18.0.1 -d 192.168.43.5/32", true},
		{"-s 192.168.43.5/32 " + mac + " -d 198.18.0.1/32", true},
		{"-s 2001:db8::1 -d fd00::5/128 " + mac, true},
		{"-s fd00::5/64 -d 2001:db8::1 " + mac, false},
		{"-s 192.168.43.5 -d 2001:db8::1 " + mac, false},
		{"-s 192.168.43.5 ! -d 198.18.0.1 " + mac, false},
		{"-s 192.168.43.5 -d 198.18.0.1 -m tcp " + mac, false},
		{"-s 192.168.43.5 -d 198.18.0.1 " + mac + " -p udp", false},
		{"-d 198.18.0.1 -d 198.18.0.1 " + mac, false},
		{"-s 192.168.43.5 " + mac, false},
		{"-s 192.168.43.5 -d 198.18.0.1 --mac-source 02:5a:00:00:00:05", false},
	} {
		if got := tacticalOwnedRow(leashMangleChainName, strings.Fields(x.row+mark)); got != x.want {
			t.Errorf("got %t: %s", got, x.row)
		}
	}
}
