//go:build android && amd64 && hnc_avd

package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Only enabled in a new disposable x86_64 AOSP emulator. No simulation hooks,
// firmware exceptions, network scans or changes to a user preference.
func TestRadioAVDReadOnly(t *testing.T) {
	prop := func(name string) string {
		b, err := exec.Command("/system/bin/getprop", name).Output()
		if err != nil {
			t.Fatal("cannot verify emulator")
		}
		return strings.TrimSpace(string(b))
	}
	api := prop("ro.build.version.sdk")
	if os.Geteuid() != 0 || os.Getenv("HNC_TEST_API") != api || (api != "36" && api != "37") ||
		prop("ro.hardware") != "ranchu" || prop("ro.boot.qemu") != "1" || prop("ro.product.cpu.abi") != "x86_64" {
		t.Fatal("requires a dedicated API 36/37 AOSP emulator")
	}
	const dir = "/data/local/tmp/hnc-kvm"
	c := newRadioTrialController(dir)
	s := &server{hncDir: dir, radioTrial: c}
	if c.loadFailed || c.trial != nil || len(c.profiles)+len(c.validation) != 0 || !usbDexOK(s.surveyDex()) {
		t.Fatal("unsafe device qualification, stale state or invalid helper")
	}
	ctx := t.Context()
	start := time.Now()
	help, err := c.run(ctx, "cmd", "phone", "help")
	helpTime := time.Since(start)
	get, set := radioHelpCapabilities(help)
	start = time.Now()
	initial := c.slotMask(ctx, 1)
	t.Logf("command times: help=%v first_slot=%v", helpTime, time.Since(start))
	t.Logf("API %s help=%t get=%t set_syntax=%t slot1_known=%t", api, err == nil, get, set, initial != 0)
	if err != nil || !get || initial == 0 {
		t.Error("phone command read failed under production limits")
	}
	if !set {
		t.Error("expected AOSP setter syntax missing from help")
	}
	// Call the handler directly so it owns the normal 18s deadline.
	req := httptest.NewRequest("POST", "/api/radio/preference", strings.NewReader(`{"op":"check"}`))
	req.RemoteAddr = "127.0.0.1:54321"
	w := httptest.NewRecorder()
	start = time.Now()
	s.changeRadioPreference(w, req)
	var reply struct {
		OK         bool                  `json:"ok"`
		Preference radioPreferenceStatus `json:"preference"`
	}
	if json.Unmarshal(w.Body.Bytes(), &reply) != nil {
		t.Fatal("invalid preference response")
	}
	v := reply.Preference
	t.Logf("HTTP %d preference=%s elapsed=%v", w.Code, v.State, time.Since(start))
	if v.CanTrial || v.CanVerify || v.CanKeep || v.CanRestore || v.Token != "" || c.trial != nil {
		t.Fatal("unexpected write capability")
	}
	if w.Code != 200 || !reply.OK || v.State != "readonly" || v.Check == nil || !v.Check.Slots[0].Known {
		t.Error("production handler did not confirm the first slot")
	} else if first := v.Check.Slots[0]; first.Slot != 1 || first.LTE != (initial&radioLTE != 0) || first.NR != (initial&radioNR != 0) {
		t.Error("slot 1 does not match the command read")
	}
	start = time.Now()
	a := s.androidAccess(ctx, false)
	t.Logf("helper state=%s user_policy=%s elapsed=%v", a.State, a.User, time.Since(start))
	if a.State != "sampled" || (a.User != "LTE" && a.User != "LTE_NR" && a.User != "NR" && a.User != "OTHER") {
		t.Error("helper did not confirm user preference")
	}
	if a.State == "sampled" && (a.Slot != 1 || (a.User == "LTE" || a.User == "LTE_NR") != (initial&radioLTE != 0) || (a.User == "NR" || a.User == "LTE_NR") != (initial&radioNR != 0)) {
		t.Error("helper contradicts single-SIM slot or command policy")
	}
	if c.slotMask(ctx, 1) != initial {
		t.Error("preference changed or second read failed")
	}
	if _, e := os.Stat(c.path()); !os.IsNotExist(e) {
		t.Error("recovery state present or unreadable")
	}
}
