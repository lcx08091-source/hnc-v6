package main

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLeashIdleRestartPendingCleanup(t *testing.T) {
	s, _, dir := newV6TestMux(t)
	path := filepath.Join(dir, "run", "update_leash_active.json")
	writeFileT(t, path, "{\"leashed\":[],\"pending_cleanup\":true}")
	e := newUpdateLeashEngine(s)
	calls := 0
	e.mangleApplyFn = func(bool, string) error { return nil }
	e.removeNativeFn = func(string, uint32) error { calls++; return nil }
	e.flowsHook = func() []UpdateFlowInput { t.Fatal("no-client release sampled live flows"); return nil }
	for range 3 {
		if _, armed := e.evalNoClientsRelease(time.Now()); armed {
			t.Fatal("idle release scheduled repeated work")
		}
	}
	if b, err := os.ReadFile(path); err != nil || calls != 1 || !strings.Contains(string(b), "\"pending_cleanup\": false") {
		t.Fatalf("cold idle cleanup calls=%d error=%v body=%s", calls, err, b)
	}
}

func TestLeashDurableCleanupReceipt(t *testing.T) {
	s, _, dir := newV6TestMux(t)
	path := filepath.Join(dir, "run", "update_leash_active.json")
	e := s.v6State().leash
	calls := 0
	e.mangleApplyFn = func(bool, string) error { return nil }
	e.removeNativeFn = func(string, uint32) error { return nil }
	e.applyDataplaneFn = func(string, uint32, int) error {
		calls++
		b, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(b), "\"pending_cleanup\": true") {
			t.Errorf("activation preceded recovery evidence: %v %s", err, b)
		}
		return nil
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	flow := []UpdateFlowInput{leashSample620()}
	e.ObserveFlows(now, flow)
	if calls != 0 || e.summary()["dataplane_status"] != "partial" {
		t.Errorf("active without a durable recovery record: calls=%d %+v", calls, e.summary())
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	e.ObserveFlows(now.Add(time.Second), flow)
	info, err := os.Stat(path)
	if err != nil || calls != 1 || info.Mode().Perm() != 0600 || e.summary()["applied_count"] != 1 {
		t.Fatalf("activation after recovery: %+v %v calls=%d %+v", info, err, calls, e.summary())
	}
	e.ObserveFlows(now.Add(2*time.Second), flow)
	stable, err := os.Stat(path)
	if err != nil || !os.SameFile(info, stable) {
		t.Fatalf("stable receipt rewritten: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	e.ObserveFlows(now.Add(3*time.Second), flow)
	if b, err := os.ReadFile(path); err != nil || !strings.Contains(string(b), "\"applied_kbps\": 1500") {
		t.Fatalf("lost receipt hidden by old digest: %v %s", err, b)
	}
	bad := filepath.Join(dir, "data", "outside.json")
	writeFileT(t, bad, "external")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(bad, path); err != nil {
		t.Fatal(err)
	}
	e.ObserveFlows(now.Add(4*time.Second), flow)
	if st := e.summary(); st["dataplane_status"] != "partial" || !strings.Contains(fmt.Sprint(st["dataplane_error"]), "记录") {
		t.Fatalf("unsafe receipt masked: %+v", st)
	}
	if st, err := os.Lstat(path); err != nil || st.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("foreign path replaced: %v %v", st, err)
	}
	if b, err := os.ReadFile(bad); err != nil || string(b) != "external" {
		t.Fatal("symlink target changed")
	}
}

func TestLeashGetWhileActiveReadsOnlyVerifiedSnapshot(t *testing.T) {
	s, mux, _ := newV6TestMux(t)
	e := s.v6State().leash
	e.activityHook = func() (<-chan struct{}, Activity) {
		return nil, Activity{Known: true, HotspotActive: true, ClientsOnline: 1}
	}
	e.simActiveHook = func() bool { return true }
	e.applyDataplaneFn = func(string, uint32, int) error { return nil }
	e.mangleApplyFn = func(bool, string) error { return nil }
	e.ObserveFlows(time.Now(), []UpdateFlowInput{leashSample620()})
	calls := 0
	e.flowsHook = func() []UpdateFlowInput { calls++; return []UpdateFlowInput{leashSample620()} }
	for range 4 {
		r := doV6JSONReq(t, mux, http.MethodGet, "/api/v6/update_leash", "")
		if r.Code != 200 || !strings.Contains(strings.ReplaceAll(r.Body.String(), " ", ""), "\"applied_count\":1") {
			t.Fatalf("stale GET snapshot: %d %s", r.Code, r.Body.String())
		}
	}
	if calls != 0 {
		t.Fatalf("GET triggered %d extra samples", calls)
	}
}
