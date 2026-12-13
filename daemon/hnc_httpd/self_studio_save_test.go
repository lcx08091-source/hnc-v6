package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func studioSaveFixture(t *testing.T) *server {
	t.Helper()
	s := &server{hncDir: t.TempDir()}
	for _, sub := range []string{"run", "data", "etc"} {
		if err := os.MkdirAll(filepath.Join(s.hncDir, sub), 0755); err != nil {
			t.Fatal(err)
		}
	}
	studioMu.Lock()
	dir, policy, stored := studioLoadedDir, studioPolicy, lastStudioRuntime
	cancelStudioLeaseLocked()
	studioLoadedDir = ""
	studioPolicy = selfStudioPolicy{}
	studioMu.Unlock()
	prev := actState.cur.Load()
	actState.cur.Store(&Activity{Known: true, ScreenKnown: true, ScreenOn: true})
	t.Cleanup(func() {
		studioMu.Lock()
		cancelStudioLeaseLocked()
		studioLoadedDir, studioPolicy, lastStudioRuntime = dir, policy, stored
		studioMu.Unlock()
		actState.cur.Store(prev)
	})
	return s
}

func studioRequest(handler http.HandlerFunc, method, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	handler(w, httptest.NewRequest(method, "/", strings.NewReader(body)))
	return w
}

func TestSelfStudioRejectsMutationOnBadRequests(t *testing.T) {
	s := studioSaveFixture(t)
	for _, h := range []http.HandlerFunc{s.apiAutoExpandToggle, s.apiAutoPromoteToggle, s.apiSelfToggle} {
		for _, tc := range []struct {
			method, body string
			code         int
		}{
			{"PUT", `{"enabled":true}`, 405},
			{"POST", `{"enabled":null}`, 400},
			{"POST", `{"enabled":"false"}`, 400},
			{"POST", `{"enabled":true}{}`, 400},
		} {
			w := studioRequest(h, tc.method, tc.body)
			if w.Code != tc.code {
				t.Errorf("%s %s returned %d: %s", tc.method, tc.body, w.Code, w.Body.String())
			}
			if _, err := os.Lstat(selfPolicyPath(s.hncDir)); !os.IsNotExist(err) {
				t.Fatalf("invalid %s %s persisted policy", tc.method, tc.body)
			}
			if files, _ := os.ReadDir(filepath.Join(s.hncDir, "run")); len(files) != 0 {
				t.Fatalf("invalid request wrote %d markers", len(files))
			}
		}
	}
}

func TestSelfStudioReportsRealSaveFailure(t *testing.T) {
	for _, fault := range []string{"policy", "capture", "runtime", "expand", "promote"} {
		t.Run(fault, func(t *testing.T) {
			s := studioSaveFixture(t)
			paths := map[string]string{"policy": selfPolicyPath(s.hncDir), "capture": s.selfFlagPath(), "runtime": selfRuntimePath(s.hncDir), "expand": s.autoExpandFlagPath(), "promote": s.autoPromoteFlagPath()}
			if err := os.Mkdir(paths[fault], 0755); err != nil {
				t.Fatal(err)
			}
			w := studioRequest(s.apiSelfToggle, http.MethodPost, `{"enabled":true}`)
			if w.Code < 400 || !strings.Contains(w.Body.String(), "error") {
				t.Errorf("reported success after %s failure: %d %s", fault, w.Code, w.Body.String())
			}
			if p := loadStudioPolicy(s.hncDir); p.Mode != "off" {
				t.Errorf("failed start retained persistent consent: %+v", p)
			}
			for _, path := range []string{selfOptInPath(s.hncDir), s.selfFlagPath(), s.autoExpandFlagPath(), s.autoPromoteFlagPath()} {
				if fi, err := os.Lstat(path); err == nil && fi.Mode().IsRegular() {
					t.Errorf("failed start left active %s", path)
				}
			}
			if fi, err := os.Lstat(paths[fault]); err != nil || !fi.IsDir() {
				t.Fatal("non-HNC directory was removed")
			}
		})
	}
}

func TestSelfStudioUnauthorizedAutoToggleOnlySavesPreference(t *testing.T) {
	s := studioSaveFixture(t)
	for _, h := range []http.HandlerFunc{s.apiAutoExpandToggle, s.apiAutoPromoteToggle} {
		w := studioRequest(h, http.MethodPost, `{"enabled":true}`)
		if w.Code != 200 {
			t.Fatal(w.Body.String())
		}
	}
	p := loadStudioPolicy(s.hncDir)
	if p.Mode != "off" || !p.AutoExpand || !p.AutoPromote {
		t.Fatalf("saved preference mismatch: %+v", p)
	}
	for _, path := range []string{s.autoExpandFlagPath(), s.autoPromoteFlagPath(), s.selfFlagPath()} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("flag enabled without capture consent: %s", path)
		}
	}
}

func TestSelfStudioRejectsMalformedLeaseInput(t *testing.T) {
	s := studioSaveFixture(t)
	for _, p := range []map[string]string{
		{"mode": "lease_15m", "auto_stop_min": "-1"},
		{"mode": "lease_15m", "auto_stop_min": "181"},
		{"mode": "smart_screen", "auto_expand": "maybe"},
		{"mode": "full", "auto_promote": "maybe"},
	} {
		if out := actionSelfStudioStart(s, p); out.OK {
			t.Fatalf("accepted invalid lease or bool: %+v", p)
		}
	}
	if _, err := os.Lstat(selfPolicyPath(s.hncDir)); !os.IsNotExist(err) {
		t.Fatal("invalid params changed policy")
	}
}

func TestSelfStudioOnlyReportsLiveCapture(t *testing.T) {
	s := studioSaveFixture(t)
	if err := os.WriteFile(selfPolicyPath(s.hncDir), []byte(`{"mode":"smart_screen"}`), 0644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		age       int64
		open      any
		capturing bool
	}{
		{0, nil, false}, {0, false, false}, {0, true, true}, {100, true, false}, {-300, true, false},
	} {
		b, _ := json.Marshal(map[string]any{"generated_at": time.Now().Unix() - tc.age, "self": map[string]any{"enabled": true, "interfaces": []any{map[string]any{"name": "ccmni0", "capture_open": tc.open}}}})
		if err := os.WriteFile(filepath.Join(s.hncDir, "run", "dpi_state.json"), b, 0644); err != nil {
			t.Fatal(err)
		}
		w := studioRequest(s.apiSelfStudio, "GET", "")
		var view struct {
			Capture struct {
				Active    bool `json:"capturing_now"`
				Requested bool `json:"capture_requested"`
			} `json:"capture"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil || view.Capture.Active != tc.capturing || !view.Capture.Requested {
			t.Errorf("age=%d open=%v: capture=%+v, err=%v", tc.age, tc.open, view.Capture, err)
		}
	}
}

func TestSelfStudioToggleLeaseAndFailureToPersistStop(t *testing.T) {
	s := studioSaveFixture(t)
	actState.cur.Store(&Activity{Known: true, ScreenKnown: true, ScreenOn: false})
	if result := actionSelfStudioStart(s, map[string]string{"mode": "lease_15m", "auto_stop_min": "2"}); !result.OK || result.Status != "pending_sync" {
		t.Fatalf("unconfirmed start: %+v", result)
	}
	before := loadStudioPolicy(s.hncDir)
	w := studioRequest(s.apiSelfToggle, http.MethodPost, `{"enabled":true}`)
	var got studioChange
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || !got.CaptureRequested || !got.SelfCaptureEnabled || got.Synced || got.Status != "pending_sync" {
		t.Fatalf("invalid toggle response: %v %s", err, w.Body.String())
	}
	if p := loadStudioPolicy(s.hncDir); p.LeaseEndUnix != before.LeaseEndUnix || p.PrevMode != "off" || p.Mode != "lease_15m" {
		t.Fatalf("renewed or upgraded lease: %+v", p)
	}
	policy := selfPolicyPath(s.hncDir)
	if err := os.Rename(policy, policy+".blocked"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(policy, 0755); err != nil {
		t.Fatal(err)
	}
	w = studioRequest(s.apiSelfToggle, http.MethodPost, `{"enabled":false}`)
	if w.Code < 400 {
		t.Fatalf("failed persistent revoke falsely succeeded: %s", w.Body.String())
	}
	for _, path := range []string{s.autoExpandFlagPath(), s.autoPromoteFlagPath(), s.selfFlagPath()} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("unwanted permission after revoke: %s", path)
		}
	}
	studioMu.Lock()
	defer studioMu.Unlock()
	if studioStopTimer != nil || studioPolicy.Mode != "off" {
		t.Fatal("revoke did not stop runtime lease")
	}
}

func TestSelfStudioToggleConcurrentPreferencesAndCorruptPolicy(t *testing.T) {
	s := studioSaveFixture(t)
	responses := make(chan int, 2)
	for _, h := range []http.HandlerFunc{s.apiAutoExpandToggle, s.apiAutoPromoteToggle} {
		go func(handler http.HandlerFunc) {
			responses <- studioRequest(handler, http.MethodPost, `{"enabled":false}`).Code
		}(h)
	}
	for range 2 {
		if code := <-responses; code != 200 {
			t.Fatalf("preference request failed: %d", code)
		}
	}
	if p := loadStudioPolicy(s.hncDir); p.Mode != "off" || p.AutoExpand || p.AutoPromote {
		t.Fatalf("lost concurrent change: %+v", p)
	}
	old := []byte(`{"mode":"off"`)
	if err := os.WriteFile(selfPolicyPath(s.hncDir), old, 0644); err != nil {
		t.Fatal(err)
	}
	w := studioRequest(s.apiSelfToggle, http.MethodPost, `{"enabled":true}`)
	if w.Code < 400 {
		t.Fatalf("overwrote malformed policy: %s", w.Body.String())
	}
	if b, err := os.ReadFile(selfPolicyPath(s.hncDir)); err != nil || string(b) != string(old) {
		t.Fatal("malformed policy not preserved")
	}
}

func TestSelfStudioToggleScreenAndPokeAcknowledgement(t *testing.T) {
	s := studioSaveFixture(t)
	actState.cur.Store(&Activity{Known: true, ScreenKnown: false, ScreenOn: true})
	if err := os.WriteFile(filepath.Join(s.hncDir, "run", "dpid.pid"), []byte("1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	poke := filepath.Join(s.hncDir, "run", "self_studio.poke")
	done := make(chan bool, 1)
	go func() {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if os.Remove(poke) == nil {
				done <- true
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		done <- false
	}()
	w := studioRequest(s.apiSelfToggle, http.MethodPost, `{"enabled":true}`)
	var got studioChange
	if !<-done || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Mode != "smart_screen" || !got.Enabled || !got.Synced || got.Status != "ok" || got.CaptureRequested || got.SelfCaptureEnabled {
		t.Fatalf("screen unknown must withhold capture despite acknowledged policy: %s", w.Body.String())
	}
	if err := os.Mkdir(poke, 0755); err != nil {
		t.Fatal(err)
	}
	if pokeDPIDStudio(s.hncDir, 50*time.Millisecond) {
		t.Fatal("poke failure reported as acknowledged")
	}
}

func TestSelfStudioDistinguishesCaptureAndAttribution(t *testing.T) {
	s := studioSaveFixture(t)
	if err := os.WriteFile(selfPolicyPath(s.hncDir), []byte("{\"mode\":\"smart_screen\"}"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		age     int64
		sources int
		pkg     bool
		want    string
	}{{0, 4, true, "active"}, {0, 1, true, "partial"}, {0, 4, false, "partial"}, {0, 0, false, "unavailable"}, {45, 4, true, "stale"}, {-60, 4, true, "stale"}} {
		now := time.Now().Unix()
		b, _ := json.Marshal(map[string]any{"generated_at": now, "self": map[string]any{"enabled": true, "observed_at": now, "attribution_status": "active", "attribution_sources": tc.sources, "attribution_expected": 4, "package_map_available": tc.pkg, "last_attrib_tick": now - tc.age, "interfaces": []any{map[string]any{"name": "ccmni0", "capture_open": true}}}})
		if err := os.WriteFile(filepath.Join(s.hncDir, "run", "dpi_state.json"), b, 0600); err != nil {
			t.Fatal(err)
		}
		w := studioRequest(s.apiSelfStudio, "GET", "")
		var view map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil {
			t.Fatal(err)
		}
		c, ok := view["capture"].(map[string]any)
		if !ok || c["capturing_now"] != true || c["attribution_status"] != tc.want {
			t.Fatalf("抓包和归属可见性混淆: %+v，期待 %s", c, tc.want)
		}
	}
}
