//go:build android && amd64 && hnc_avd

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ADB stdin/stdout is a private, bounded transport. Never open a port. Only
// accept the expected local preference sequence on a fresh virtual SIM. The
// caller verifies emulator identity, API, seeded path and SIM before entry.
func avdBrowser(t *testing.T, dir string, c *radioTrialController, before cardSlot, api string) {
	if (api != "36" && api != "37") || before.mask&radioNR == 0 || radioComparable(before.mask)&radioLTE == 0 {
		t.Fatal("expected a stock LTE + NR virtual SIM")
	}
	key := filepath.Join(dir, localAdminSecretRelPath)
	h, err := os.OpenFile(key, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal("private AVD fixture not clean")
	}
	defer os.Remove(key)
	_, err = h.WriteString(strings.Repeat("01", 32))
	if e := h.Close(); e != nil || err != nil {
		t.Fatal("fixture write failed")
	}
	s := newServer(dir)
	s.radioTrial = c
	mux := s.handler()
	stop, done := make(chan struct{}), make(chan struct{})
	go func() { defer close(done); s.radioTrialLoop(stop) }()
	defer func() { close(stop); <-done }()
	expected := []string{"disable_nr", "keep", "allow_nr", "restore", "allow_nr", "keep"}
	states := []string{"trial", "kept", "trial", "restored", "trial", "kept"}
	nr := []bool{false, false, true, false, true, true}
	input := bufio.NewScanner(os.Stdin)
	input.Buffer(make([]byte, 2048), 4096)
	i := 0
	checked := false
	fmt.Println("BROWSER_READY")
	for n := 0; n < 20 && input.Scan(); n++ {
		if input.Text() == "END" {
			if i != len(expected) || !checked {
				t.Fatal("browser sequence incomplete")
			}
			if _, err = os.Lstat(filepath.Join(dir, "data", "radio_trial.pending")); !os.IsNotExist(err) {
				t.Fatal("pending record retained")
			}
			t.Log("Browser and disposable virtual SIM returned to baseline (API " + api + ")")
			return
		}
		var in struct{ Body, Csrf, Content, Admin string }
		var payload struct{ Op string }
		if json.Unmarshal(input.Bytes(), &in) != nil || len(in.Body) > 1024 || json.Unmarshal([]byte(in.Body), &payload) != nil {
			t.Fatal("invalid input")
		}
		write := payload.Op != "state"
		if write && (i >= len(expected) || payload.Op != expected[i]) {
			t.Fatal("unplanned request")
		}
		req := httptest.NewRequest("POST", "/api/radio/preference", strings.NewReader(in.Body))
		req.RemoteAddr = "127.0.0.1:4100"
		req.Header.Set("X-HNC-CSRF", in.Csrf)
		req.Header.Set("Content-Type", in.Content)
		req.Header.Set("X-HNC-Local-Admin", in.Admin)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		var r struct {
			OK         bool                  `json:"ok"`
			Preference radioPreferenceStatus `json:"preference"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &r) != nil || !r.OK || strings.Contains(w.Body.String(), before.binding) || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
			t.Fatalf("HTTP %s failed with status %d", payload.Op, w.Code)
		}
		if write {
			if r.Preference.State != states[i] {
				t.Fatalf("step %d unexpected state %s", i+1, r.Preference.State)
			}
			want := before.mask
			if !nr[i] {
				want &^= radioNR
			}
			f, ok := parseCardFrame(c.bridge(t.Context(), "READ"))
			if !ok || f.slots[0].binding != before.binding || f.slots[1].issue != "ABSENT" || radioComparable(f.slots[0].mask) != radioComparable(want) ||
				c.slotMask(t.Context(), 1)&(radioNR|radioLTE) != radioComparable(want)&(radioNR|radioLTE) {
				t.Fatal("USER or independent cmd phone mismatch")
			}
			c.mu.Lock()
			pending := c.trial != nil
			consistent := !c.loadFailed && pending == (states[i] == "trial") && (!pending || c.ownsRecord())
			c.mu.Unlock()
			if !consistent {
				t.Fatal("journal mismatch")
			}
			fmt.Printf("BROWSER_STEP %d %s %s readback-ok\n", i+1, payload.Op, r.Preference.State)
			i++
		} else if i == len(expected) {
			checked = r.Preference.State == "ready"
		}
		// No API bodies or fixture credentials in the job logs. The parent
		// consumes these lines on a private pipe with shell tracing off.
		fmt.Println("BROWSER_JSON " + strings.TrimSpace(w.Body.String()))
	}
	t.Fatal("browser pipe interrupted")
}
