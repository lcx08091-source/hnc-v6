//go:build android && amd64 && hnc_avd

package main

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Only for this disposable CI branch. Use a stock QEMU virtual SIM, the
// production DEX, handler, recovery file and unmodified 60 second deadline.
func TestRadioAVDVirtualTrial(t *testing.T) {
	prop := func(name string) string {
		out, err := exec.Command("/system/bin/getprop", name).Output()
		if err != nil {
			t.Fatal("unverified emulator")
		}
		return strings.TrimSpace(string(out))
	}
	api := prop("ro.build.version.sdk")
	level, err := strconv.Atoi(api)
	const dir = "/data/local/tmp/hnc-kvm"
	if os.Geteuid() != 0 || os.Getenv("HNC_AVD_TRIAL") != "fresh-guest-only" || os.Getenv("HNC_TEST_API") != api || err != nil || level < 31 || level > 37 ||
		prop("ro.hardware") != "ranchu" || prop("ro.boot.qemu") != "1" || prop("ro.product.cpu.abi") != "x86_64" {
		t.Fatal("requires a disposable stock API 31-37 emulator")
	}
	c := newRadioTrialController(dir)
	s := &server{hncDir: dir, radioTrial: c}
	if c.loadFailed || c.trial != nil || c.bridge == nil || !usbDexOK(s.surveyDex()) {
		t.Fatal("unexpected initial guest state")
	}
	original := avdCards(t, c, level, c.slotMask(t.Context(), 1))
	before := original.slots[0]
	if t.Failed() || before.binding == "" || radioComparable(before.mask)&radioLTE == 0 || original.slots[1].issue != "ABSENT" {
		t.Fatal("unexpected virtual SIM configuration")
	}
	state := avdPreference(t, s, "state", original)
	avdCompareCards(t, state, original, true)
	if t.Failed() {
		t.Fatal("no valid virtual SIM ticket")
	}
	op := "disable_nr"
	if before.mask&radioNR == 0 {
		op = "allow_nr"
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() { defer close(done); s.radioTrialLoop(stop) }()
	defer func() { close(stop); <-done }()
	body, _ := json.Marshal(map[string]string{"op": op, "token": state.Cards.Slots[0].Token})
	req := httptest.NewRequest("POST", "/api/radio/preference", strings.NewReader(string(body)))
	req.RemoteAddr = "127.0.0.1:54321"
	w := httptest.NewRecorder()
	start := time.Now()
	s.changeRadioPreference(w, req)
	var r struct {
		OK         bool                  `json:"ok"`
		Preference radioPreferenceStatus `json:"preference"`
	}
	if json.Unmarshal(w.Body.Bytes(), &r) != nil || strings.Contains(w.Body.String(), before.binding) {
		t.Fatal("invalid or unsanitized reply")
	}
	v := r.Preference
	t.Logf("virtual SIM op=%s status=%d state=%s remaining=%d", op, w.Code, v.State, v.Seconds)
	if w.Code != 200 || !r.OK || v.State != "trial" || v.Slot != 1 || !v.CanRestore || v.Seconds <= 0 || v.Seconds > 60 {
		// The detail is a fixed, user-facing status, never a raw response.
		t.Fatalf("virtual trial not established: %s", v.Detail)
	}
	c.mu.Lock()
	p := c.trial
	valid := p != nil && p.Bridge && p.ID == before.binding && p.Slot == 1 && p.Before == before.mask && p.Target == before.mask^radioNR && p.Peer == "" && c.ownsRecord()
	c.mu.Unlock()
	if !valid {
		t.Fatal("journal does not match initial and selected masks")
	}
	verify := func(expected int) {
		t.Helper()
		f, ok := parseCardFrame(c.bridge(t.Context(), "READ"))
		if !ok || f.slots[0].binding != before.binding || f.slots[1].issue != "ABSENT" || radioComparable(f.slots[0].mask) != radioComparable(expected) {
			t.Fatal("USER mask or routing differs from expected value")
		}
		if c.slotMask(t.Context(), 1)&(radioNR|radioLTE) != radioComparable(expected)&(radioNR|radioLTE) {
			t.Fatal("independent cmd phone disagrees with API")
		}
	}
	verify(before.mask ^ radioNR)
	t.Log("virtual SIM changed: independent command and complete USER mask agree; recovery file owned")
	// Do not use the HTTP handler, manual restore or any other mechanism to
	// force reconciliation. Only observe expiry and the controller's receipt.
	timer := time.NewTicker(time.Second)
	defer timer.Stop()
	for range timer.C {
		c.mu.Lock()
		pending := c.trial != nil
		restored := !c.loadFailed && c.last != nil && c.last.State == "restored"
		c.mu.Unlock()
		if !pending {
			if !restored {
				t.Fatal("no recovery receipt")
			}
			break
		}
		if time.Since(start) > 100*time.Second {
			t.Fatal("virtual SIM did not recover within budget")
		}
	}
	if _, err := os.Lstat(c.path()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("residual recovery file")
	}
	verify(before.mask)
	elapsed := time.Since(start)
	if elapsed < 60*time.Second || elapsed > 110*time.Second {
		t.Fatalf("unexpected recovery latency: %v", elapsed)
	}
	t.Logf("Virtual SIM automatic recovery passed (API %s) elapsed=%v, original USER mask and independent command verified", api, elapsed)
}
