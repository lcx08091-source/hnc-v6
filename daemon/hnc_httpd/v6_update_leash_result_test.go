package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func leashSample620() UpdateFlowInput {
	return UpdateFlowInput{FlowKey: "tcp|192.168.43.2|3210|13.107.4.50|443", MAC: "02:00:00:00:00:02", SrcIP: "192.168.43.2", DstIP: "13.107.4.50", DstHost: "dl.delivery.mp.microsoft.com", Proto: "tcp", DownBytes: 260 << 20, DownBps: 10000000}
}

func TestLeashRequiresTCAndMangleReceipts(t *testing.T) {
	for _, failure := range []string{"tc", "mark", "remove"} {
		t.Run(failure, func(t *testing.T) {
			srv, _, _ := newV6TestMux(t)
			e := srv.v6State().leash
			now := time.Now()
			fail := true
			deny := func(phase string) error {
				if fail && phase == failure {
					return errors.New("injected failure")
				}
				return nil
			}
			tries := 0
			e.applyDataplaneFn = func(string, uint32, int) error { return deny("tc") }
			e.removeNativeFn = func(string, uint32) error { tries++; return deny("remove") }
			e.mangleApplyFn = func(_ bool, payload string) error {
				if strings.Contains(payload, "-A ") {
					return deny("mark")
				}
				return nil
			}
			flow := []UpdateFlowInput{leashSample620()}
			got := e.ObserveFlows(now, flow)
			if len(got) != 1 {
				t.Fatalf("missing candidate %+v", got)
			}
			if failure != "remove" {
				if got[0].AppliedKbps != 0 || e.summary()["dataplane_status"] != "partial" {
					t.Fatalf("claimed rate without %s: %+v", failure, got[0])
				}
				fail = false
				got = e.ObserveFlows(now.Add(16*time.Second), flow)
			}
			if got[0].AppliedKbps != 1500 {
				t.Fatalf("validated session missing %+v", got[0])
			}
			if failure == "remove" {
				e.ObserveFlows(now.Add(time.Hour), nil)
				if tries != 1 || e.summary()["dataplane_status"] != "partial" {
					t.Fatalf("lost cleanup error: tries=%d summary=%+v", tries, e.summary())
				}
				fail = false
				e.ObserveFlows(now.Add(2*time.Hour), nil)
				if tries != 2 || e.summary()["dataplane_status"] != "idle" {
					t.Fatalf("cleanup not retried: tries=%d summary=%+v", tries, e.summary())
				}
			}
		})
	}
}

func TestLeashMultiEndpointAndReassignedSource(t *testing.T) {
	srv, _, _ := newV6TestMux(t)
	e := srv.v6State().leash
	var v4 string
	e.applyDataplaneFn = func(string, uint32, int) error { return nil }
	e.mangleApplyFn = func(v6 bool, payload string) error {
		if !v6 {
			v4 = payload
		}
		return nil
	}
	a, b := leashSample620(), leashSample620()
	b.FlowKey = "second"
	b.DstIP = "13.107.4.51"
	got := e.ObserveFlows(time.Now(), []UpdateFlowInput{a, b})
	if len(got) != 1 || got[0].AppliedKbps == 0 || !strings.Contains(v4, a.DstIP+"/32") || !strings.Contains(v4, b.DstIP+"/32") {
		t.Errorf("missing sibling endpoint: %+v %s", got, v4)
	}
	if len(got) != 1 {
		return
	}
	v4, _ = BuildUpdateLeashManglePayloads(got, map[string][]string{a.MAC: {"192.168.43.7"}, "02:00:00:00:00:09": {a.SrcIP}})
	if strings.Contains(v4, a.SrcIP+"/32") {
		t.Errorf("stale client address still targeted: %s", v4)
	}
}

func TestLeashRejectsPerDeviceConflictOnly(t *testing.T) {
	srv, _, dir := newV6TestMux(t)
	e := srv.v6State().leash
	var v4 string
	e.applyDataplaneFn = func(string, uint32, int) error { return nil }
	e.mangleApplyFn = func(v6 bool, payload string) error {
		if !v6 {
			v4 = payload
		}
		return nil
	}
	a, b := leashSample620(), leashSample620()
	b.FlowKey = "second-connection"
	b.MAC = "02:00:00:00:00:03"
	b.SrcIP = "192.168.43.3"
	b.DstIP = "13.107.4.51"
	writeFileT(t, dir+"/data/rules.json", fmt.Sprintf(`{"devices":{"%s":{"app_qos":true,"mark_id":5}}}`, a.MAC))
	now := time.Now()
	for i := range 2 {
		got := e.ObserveFlows(now.Add(time.Duration(i)*time.Second), []UpdateFlowInput{a, b})
		st := e.summary()
		if len(got) != 2 || st["dataplane_status"] != "partial" || st["applied_count"] != 1 || strings.Contains(v4, a.DstIP) || !strings.Contains(v4, b.DstIP) {
			t.Fatalf("mixed receipt: %+v payload=%s", st, v4)
		}
	}
}

func TestLeashGenerationBoundAndRecheck(t *testing.T) {
	srv, _, dir := newV6TestMux(t)
	e := srv.v6State().leash
	idx := 9
	withMockDPTierHooks(t, func(h *dpTierHooks) {
		h.ifaceIndex = func(name string) (int, error) {
			if name == "wlan2" {
				return idx, nil
			}
			return 0, errors.New("offline")
		}
	})
	writeFileT(t, filepath.Join(dir, "run", "hnc_state"), "ACTIVE:wlan2\n")
	n := 0
	e.applyDataplaneFn = func(string, uint32, int) error { n++; return nil }
	e.mangleApplyFn = func(bool, string) error { return nil }
	flow := []UpdateFlowInput{leashSample620()}
	now := time.Now()
	step := func(offset, expected int) {
		t.Helper()
		got := e.ObserveFlows(now.Add(time.Duration(offset)*time.Second), flow)
		if n != expected || len(got) != 1 || got[0].AppliedKbps != 1500 {
			t.Fatalf("offset=%d expected=%d got=%d sessions=%+v", offset, expected, n, got)
		}
	}
	for i := 0; i < 5; i++ {
		step(i, 1)
	}
	idx = 19
	step(5, 2)
	writeFileT(t, filepath.Join(dir, "run", "tc_root_owned_wlan2"), "wlan2")
	step(6, 3)
	step(20, 3)
	step(21, 4)
	writeFileT(t, filepath.Join(dir, "run", "cleanup_rules.marker"), fmt.Sprint(time.Now().Unix()))
	if got := e.ObserveFlows(now.Add(time.Minute), flow); n != 4 || got[0].AppliedKbps != 0 {
		t.Fatal("manual cleanup not respected")
	}
	if err := os.Remove(filepath.Join(dir, "run", "cleanup_rules.marker")); err != nil {
		t.Fatal(err)
	}
	step(61, 5)
}

func TestLeashRemovalPendingSurvivesRestart(t *testing.T) {
	srv, _, dir := newV6TestMux(t)
	e := srv.v6State().leash
	e.applyDataplaneFn = func(string, uint32, int) error { return nil }
	e.mangleApplyFn = func(bool, string) error { return nil }
	e.removeNativeFn = func(string, uint32) error { return errors.New("busy") }
	now := time.Now()
	e.ObserveFlows(now, []UpdateFlowInput{leashSample620()})
	e.ObserveFlows(now.Add(time.Hour), nil)
	p := filepath.Join(dir, "run", "update_leash_active.json")
	if raw, err := os.ReadFile(p); err != nil || !strings.Contains(string(raw), `"pending_cleanup": true`) {
		t.Fatalf("missing receipt: %v %s", err, raw)
	}
	after := newUpdateLeashEngine(srv)
	after.mangleApplyFn = e.mangleApplyFn
	calls := 0
	after.removeNativeFn = func(string, uint32) error { calls++; return nil }
	after.ObserveFlows(now.Add(time.Hour), nil)
	after.ObserveFlows(now.Add(2*time.Hour), nil)
	if raw, err := os.ReadFile(p); err != nil || calls != 1 || strings.Contains(string(raw), `"pending_cleanup": true`) {
		t.Fatalf("restart cleanup: calls=%d error=%v %s", calls, err, raw)
	}
}

func TestLeashConcurrentSnapshotsSeeOnlyReceipts(t *testing.T) {
	srv, _, _ := newV6TestMux(t)
	e := srv.v6State().leash
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	e.applyDataplaneFn = func(string, uint32, int) error { once.Do(func() { close(entered); <-release }); return nil }
	e.mangleApplyFn = func(bool, string) error { return nil }
	var group sync.WaitGroup
	group.Add(1)
	go func() { defer group.Done(); e.ObserveFlows(time.Now(), []UpdateFlowInput{leashSample620()}) }()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("apply missing")
	}
	got := e.summary()
	if got["dataplane_status"] != "pending_sync" || got["applied_count"] != 0 {
		t.Error(got)
	}
	close(release)
	group.Wait()
	if e.summary()["applied_count"] != 1 || e.ReadOnlySnapshot()["applied_count"] != 0 {
		t.Fatal("wrong active/offline state")
	}
}

func TestLeashReclassifiesRestoredPacketsPerCurrentEndpoint(t *testing.T) {
	const mac = "02:5a:00:00:00:05"
	active := []UpdateLeashSession{
		{MAC: mac, SrcIP: "192.168.43.5", DstIP: "198.18.0.2"},
		{MAC: mac, SrcIP: "fd00::5", DstIP: "2001:db8::2"},
	}
	v4, v6 := BuildUpdateLeashManglePayloads(active, map[string][]string{mac: {"192.168.43.5", "fd00::5"}})
	const reset = "-A HNC_V6_LEASH -m mark --mark 0x03000000/0x03800000 -j MARK --set-xmark 0x0/0x03000000"
	for _, test := range []struct{ payload, client, server string }{
		{v4, "192.168.43.5/32", "198.18.0.2/32"}, {v6, "fd00::5/128", "2001:db8::2/128"},
	} {
		lines := strings.Split(test.payload, "\n")
		if len(lines) < 7 || lines[2] != reset || strings.Contains(test.payload, "--restore-mark") {
			t.Errorf("stale connmark can reselect a bypassed connection:\n%s", test.payload)
		}
		if !strings.Contains(test.payload, "-m mac --mac-source "+mac+" -d "+test.server+" -j MARK --set-xmark 0x03000000/0x03000000") ||
			!strings.Contains(test.payload, "-s "+test.server+" -d "+test.client+" -j MARK --set-xmark 0x03000000/0x03000000") {
			t.Errorf("missing current forward endpoints:\n%s", test.payload)
		}
	}
}
