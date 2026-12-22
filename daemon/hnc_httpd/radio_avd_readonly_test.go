//go:build android && amd64 && hnc_avd

package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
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
	level, parseErr := strconv.Atoi(api)
	boot := prop("ro.boot.qemu")
	qemu := boot == "1" || (level <= 30 && boot == "" && prop("ro.kernel.qemu") == "1")
	if os.Geteuid() != 0 || os.Getenv("HNC_TEST_API") != api || parseErr != nil || level < 29 || level > 37 ||
		prop("ro.hardware") != "ranchu" || !qemu || prop("ro.product.cpu.abi") != "x86_64" {
		t.Fatal("requires a dedicated API 29–37 AOSP emulator")
	}
	const dir = "/data/local/tmp/hnc-kvm"
	c := newRadioTrialController(dir)
	s := &server{hncDir: dir, radioTrial: c}
	if c.loadFailed || c.trial != nil || len(c.profiles)+len(c.validation) != 0 || !usbDexOK(s.surveyDex()) {
		t.Fatal("unsafe device qualification, stale state or invalid helper")
	}
	ctx := t.Context()
	var initial int
	start := time.Now()
	if level >= 31 {

		help, err := c.run(ctx, "cmd", "phone", "help")
		helpTime := time.Since(start)
		get, set := radioHelpCapabilities(help)
		start = time.Now()
		initial = c.slotMask(ctx, 1)
		t.Logf("command times: help=%v first_slot=%v", helpTime, time.Since(start))
		t.Logf("API %s help=%t get=%t set_syntax=%t slot1_known=%t", api, err == nil, get, set, initial != 0)
		if err != nil || !get || initial == 0 {
			t.Error("phone command read failed under production limits")
		}
		if !set {
			t.Error("expected AOSP setter syntax missing from help")
		}

	} else {
		// Q/R lack both AOSP shell commands and USER/CARRIER separation.
		// Require two stable preferred-mode reads, not a generic success.
		initial = avdPreferredMask(t, s)
		t.Logf("API %s default preferred mode confirmed=%t, elapsed=%v", api, initial != 0, time.Since(start))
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
	if w.Code != 200 || !reply.OK || v.State != "readonly" || v.Check == nil {
		t.Fatal("production handler did not return a read-only check")
	}
	first := &v.Check.Slots[0]
	if level < 31 {
		first = v.Check.Preferred
	} else if v.Check.Preferred != nil {
		t.Error("preferred mode mixed into USER results")
	}
	if first == nil || !first.Known || first.Slot != 1 || first.LTE != (initial&radioLTE != 0) || first.NR != (initial&radioNR != 0) {
		t.Error("slot 1 does not match the command read")
	}
	if level < 31 {
		if v.Check.Typed || v.Check.Exact || v.Check.Slots[0].Known || v.Check.Slots[1].Known || v.Known {
			t.Error("legacy mode attributed to a second card or presented as USER policy")
		}
		if avdPreferredMask(t, s) != initial {
			t.Error("legacy preferred mode changed")
		}
		if a := s.androidAccess(ctx, false); a.State != "unsupported" {
			t.Error("legacy API must not claim per-reason support")
		}
	} else {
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
	}
	if _, e := os.Stat(c.path()); !os.IsNotExist(e) {
		t.Error("recovery state present or unreadable")
	}
}

func avdPreferredMask(t *testing.T, s *server) int {
	t.Helper()
	raw, ok := s.androidPolicyFrame(t.Context(), "slots")
	if !ok {
		t.Fatalf("legacy helper state=%s", decodeRadioAccess(raw, false).State)
	}
	switch strings.TrimSuffix(raw, "\n") {
	case "HNC-PREFERRED-1 1 LTE_NR":
		return radioLTE | radioNR
	case "HNC-PREFERRED-1 1 LTE":
		return radioLTE
	case "HNC-PREFERRED-1 1 NR":
		return radioNR
	case "HNC-PREFERRED-1 1 OTHER":
		return 1
	}
	// Only structural categories may leave the emulator. Run the HTTP
	// assertion even if the direct frame is malformed.
	t.Errorf("invalid preferred frame: bytes=%d newlines=%d prefix=%t contains=%t other_slot=%t cr=%t warning=%t",
		len(raw), strings.Count(raw, "\n"), strings.HasPrefix(raw, "HNC-PREFERRED-1 "),
		strings.Contains(raw, "HNC-PREFERRED-1 "), strings.Contains(raw, "HNC-PREFERRED-1 2 "),
		strings.Contains(raw, "\r"), strings.Contains(strings.ToLower(raw), "warning"))
	return 0
}
