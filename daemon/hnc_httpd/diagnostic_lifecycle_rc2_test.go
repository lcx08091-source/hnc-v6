//go:build linux || android

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestRC2DiagnosticBusy(t *testing.T) {
	s := newServer(t.TempDir())
	s.dpVerifyMu.Lock()
	defer s.dpVerifyMu.Unlock()
	for _, tc := range []struct{ name, body string }{
		{"read", ""},
		{"verify", `{"action":"dataplane_verify_run"}`},
		{"repair", repairBody620},
		{"resync", `{"action":"dataplane_verify_run","params":{"resync":"1"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &repairResponse620{ResponseRecorder: httptest.NewRecorder()}
			if tc.body == "" {
				s.apiDataplaneVerify(w, httptest.NewRequest(http.MethodGet, "/api/dataplane_verify", nil))
			} else {
				s.handleAction(w, repairReq620(tc.body))
			}
			var resp actionResp
			if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || resp.OK || resp.Error != "diagnostic busy" || w.Code != http.StatusTooManyRequests {
				t.Fatalf("busy response = %d %s, decode error %v", w.Code, w.Body.String(), err)
			}
			if s.manualRepair.Load() || !s.actionMu.TryLock() {
				t.Fatal("busy diagnostic retained the repair or action lock")
			}
			s.actionMu.Unlock()
		})
	}
}

func TestRC2ShutdownDrainsBeforeCoreHubClose(t *testing.T) {
	e, _, _ := expressReady620(t)
	s := e.srv
	st, hub := s.v6State(), s.CoreHub()
	defer s.closeCoreHub(hub)
	// Pause each real loop in its first activity read. After TERM the last
	// Express iteration can still enqueue work before the producer exits.
	stop, releaseLoops := make(chan struct{}), make(chan struct{})
	enteredLoops := make(chan struct{}, 5)
	activity := func(clients int) func() (<-chan struct{}, Activity) {
		once := sync.OnceFunc(func() {
			enteredLoops <- struct{}{}
			<-releaseLoops
		})
		return func() (<-chan struct{}, Activity) {
			once()
			act := Activity{Known: true, HotspotActive: true, HotspotIface: "wlan2", ClientsOnline: clients}
			act.Level = act.computeLevel()
			return nil, act
		}
	}
	leakActivity := activity(0)
	st.leakGuard.activityHook = func() (<-chan struct{}, Activity, bool) {
		ch, act := leakActivity()
		return ch, act, false
	}
	e.activityHook = activity(1)
	st.leash.activityHook = activity(0)
	st.scalpel.activityHook = activity(0)
	st.thermo.activityHook = activity(0)
	entered, release := make(chan struct{}), make(chan struct{})
	finishWrite := sync.OnceFunc(func() { close(release) })
	e.nativeApplyFn = func(string, bool, uint32, int) error {
		close(entered)
		<-release
		return nil
	}
	signalStop := sync.OnceFunc(func() { close(stop) })
	finishLoops := sync.OnceFunc(func() { close(releaseLoops) })
	defer func() {
		signalStop()
		finishLoops()
		finishWrite()
		st.featureLoopsWG.Wait()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	s.StartV6FeatureLoops(stop)
	for range 5 {
		select {
		case <-enteredLoops:
		case <-ctx.Done():
			t.Fatal("not all five loops started")
		}
	}
	s.beginShutdown()
	signalStop()
	done := make(chan bool, 1)
	go func() { done <- s.drainAndCloseCoreHub(ctx, hub) }()
	assertWaiting := func(stage string) {
		t.Helper()
		select {
		case <-done:
			t.Fatalf("returned with %s still running", stage)
		case <-time.After(40 * time.Millisecond):
		}
		if got, ok := v6Registry.Load(s); !ok || got != st || hub.closed.Load() {
			t.Fatalf("released the hub or v6 state during %s", stage)
		}
	}
	assertWaiting("feature loops")
	finishLoops()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("express write never started")
	}
	assertWaiting("express write")
	finishWrite()
	select {
	case drained := <-done:
		if _, registered := v6Registry.Load(s); !drained || registered || !hub.closed.Load() {
			t.Fatalf("drained=%v registered=%v closed=%v", drained, registered, hub.closed.Load())
		}
	case <-ctx.Done():
		t.Fatal("shutdown did not finish after write completed")
	}
	if panics := s.backgroundLoops.Snapshot(); len(panics) != 0 {
		t.Fatalf("background loop panics: %v", panics)
	}
}

func TestRC2ShutdownKeepsDeadline(t *testing.T) {
	s := newServer(t.TempDir())
	hub, st := s.CoreHub(), s.v6State()
	st.featureLoopsWG.Add(1)
	defer st.featureLoopsWG.Done()
	s.beginShutdown()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if s.drainAndCloseCoreHub(ctx, hub) || !hub.closed.Load() {
		t.Fatal("expired shutdown must close the hub and report incomplete draining")
	}
}
