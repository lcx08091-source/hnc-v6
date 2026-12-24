//go:build android && amd64 && hnc_avd

package main

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"hnc.io/dpid/safeexec"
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
	// Refuse anything but read operations at the test boundary. All reads
	// still use the packaged DEX, production command and normal deadlines.
	bridge := c.bridge
	if bridge == nil {
		t.Fatal("missing Android radio bridge")
	}
	c.bridge = func(ctx context.Context, line string) string {
		if line != "READ" && line != "CHECK" && line != "MAP" && line != "RECOVER_MAP" {
			t.Error("attempted a non-read bridge invocation")
			return "INVALID"
		}
		return bridge(ctx, line)
	}
	cards := avdCards(t, c, level, initial)
	v := avdPreference(t, s, "check", cards)
	if v.State != "readonly" || v.Check == nil {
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
		if v.Cards != nil || v.Check.Typed || v.Check.Exact || v.Check.Slots[0].Known || v.Check.Slots[1].Known || v.Known {
			t.Error("legacy mode attributed to a second card or presented as USER policy")
		}
		if avdPreferredMask(t, s) != initial {
			t.Error("legacy preferred mode changed")
		}
		if a := s.androidAccess(ctx, false); a.State != "unsupported" {
			t.Error("legacy API must not claim per-reason support")
		}
	} else {
		avdCompareCards(t, v, cards, false)
		for _, op := range []string{"MAP", "RECOVER_MAP"} {
			out := c.bridge(ctx, op)
			m, ok := parseCardMap(out)
			if out == "TOPOLOGY" {
				t.Logf("%s: no physical topology; modem controls unavailable", op)
			} else if !ok || m.physical != [2]int{1, 0} || m.frame.slots[0].binding != cards.slots[0].binding || m.frame.slots[0].mask != cards.slots[0].mask || m.frame.guard != "OK" {
				t.Error("invalid physical map or policy mismatch for stock AVD")
			} else {
				t.Logf("%s: stock single-SIM topology matched", op)
			}
		}
		state := avdPreference(t, s, "state", cards)
		avdCompareCards(t, state, cards, true)
		recovery, ok := parseCardFrame(c.bridge(ctx, "CHECK"))
		if !ok || recovery.guard != "OK" || recovery.slots[1].issue != "ABSENT" {
			t.Error("recovery read missing, guarded, or unexpectedly sees a peer")
		}
		for _, f := range []cardFrame{c.cards.frame, recovery} {
			if f.slots[0].binding != cards.slots[0].binding || f.slots[0].mask != cards.slots[0].mask {
				t.Error("card binding or USER preference changed across reads")
			}
		}
		if t.Failed() {
			t.Error("range checks blocked by previous virtual SIM verification failure")
		} else {
			avdRanges(t, dir, level, prop("ro.system.build.version.incremental"), bridge, cards)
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
	}
	if _, e := os.Stat(c.path()); !os.IsNotExist(e) {
		t.Error("recovery state present or unreadable")
	}
	if !t.Failed() {
		t.Logf("Packaged RadioCards read-only check passed (API %d)", level)
	}
}

// Only a disposable guest that passed both normal and recovery card reads
// reaches this path. Compare the real packaged helper against a separate
// read of the AOSP service. Neither policy text nor digests go into CI logs.
func avdRanges(t *testing.T, dir string, level int, image string, bridge cardBridge, cards cardFrame) {
	t.Helper()
	id := cards.slots[0].binding
	if level < 31 || level > 37 || !cards.ready() || !validCardBinding(id) ||
		cards.active != 1 || cards.preferred != 1 || cards.slots[1].issue != "ABSENT" {
		t.Fatal("unverified virtual subscription for range check")
	}
	ref, digest := avdRangeReference(t, dir)
	t.Logf("selection GET reference=%s", ref)
	// Only these stock emulator builds reproduced these exact service
	// errors. No exceptions for generic errors, new images or timeouts.
	// The positive table check remains unchanged when a table is present.
	want := ref
	switch level {
	case 31, 32:
		if ref == "FRAMEWORK_NULL" && (level == 31 && image == "10064458" || level == 32 && image == "11418786") {
			want = "RANGE_FRAMEWORK"
		}
	case 33, 34, 35:
		if ref == "GET_FAILED" && (level == 33 && image == "10940250" || level == 34 && image == "11228894" || level == 35 && image == "12368160") {
			want = "RANGE_STATE"
		}
	}
	degraded := ref != want
	match := ref == "EMPTY" || ref == "TABLE" || degraded
	for i, op := range []string{"RANGES", "CHECK_RANGES"} {
		expected := op + " 1 " + id
		var raw string
		called := false
		// Restrict this call to exactly one read on the previously verified
		// card. Use the shipping controller's getRanges and its parser.
		reader := radioTrialController{bridge: func(ctx context.Context, line string) string {
			if called || line != expected {
				t.Fatal("unexpected selection-range request")
			}
			called = true
			raw = bridge(ctx, line)
			return raw
		}}
		start := time.Now()
		policy, detail := reader.getRanges(t.Context(), 1, id, i == 1)
		status := avdRangeStatus(raw, policy, detail)
		t.Logf("%s result=%s elapsed=%v", op, status, time.Since(start))
		if !called || status != want || (status == "TABLE" && rangeHash(policy) != digest) {
			match = false
		}
	}
	if !match {
		t.Error("selection GET unavailable, rejected, or inconsistent across independent reads")
		return
	}
	if degraded || ref == "EMPTY" {
		avdRejectChannelOffer(t, dir, bridge, id, want)
		t.Logf("RadioRanges negative check: API %d service=%s bridge=%s, no write offer", level, ref, want)
	}
	if degraded {
		t.Run("NativeSelectionGET", func(t *testing.T) {
			t.Skipf("stock API %d virtual modem has no usable channel GET (%s)", level, ref)
		})
		return
	}
	t.Logf("RadioRanges GET signature matched, RANGES and CHECK_RANGES agree (API %d, %s)", level, ref)
}

// Go through the same handler as the WebUI, including a fresh card
// binding, while allowing only one READ and one GET at the DEX boundary.
func avdRejectChannelOffer(t *testing.T, dir string, bridge cardBridge, id, reason string) {
	t.Helper()
	c := newRadioTrialController(dir)
	s := &server{hncDir: dir, radioTrial: c}
	calls := 0
	c.bridge = func(ctx context.Context, line string) string {
		if calls == 0 && line == "READ" || calls == 1 && line == "RANGES 1 "+id {
			calls++
			raw := bridge(ctx, line)
			if calls == 2 && raw != reason {
				t.Fatal("channel availability changed during verification")
			}
			return raw
		}
		t.Fatal("unexpected phone operation")
		return "INVALID"
	}
	req := httptest.NewRequest("POST", "/api/radio/lock", strings.NewReader(`{"op":"probe","slot":1,"backend":"android"}`))
	req.RemoteAddr = "127.0.0.1:54321"
	w := httptest.NewRecorder()
	s.changeRadioLock(w, req)
	var reply struct {
		OK   bool
		Lock radioLockStatus
	}
	if w.Code != 200 || calls != 2 || strings.Contains(w.Body.String(), id) || json.Unmarshal(w.Body.Bytes(), &reply) != nil ||
		!reply.OK || reply.Lock.State != "unavailable" || reply.Lock.Slot != 1 || reply.Lock.Backend != "android" ||
		reply.Lock.Detail == "" || reply.Lock.Token != "" || reply.Lock.Ranges != nil || reply.Lock.Options != nil ||
		reply.Lock.CanExtend || c.modem.offer.token != "" || c.trial != nil {
		t.Fatalf("selection fallback incomplete or offered an unsafe control (HTTP %d, reads %d)", w.Code, calls)
	}
}

func avdRangeStatus(raw, policy, detail string) string {
	if policy != "" && detail == "" && raw == "RANGES "+policy {
		return "TABLE"
	}
	if policy != "" || detail == "" {
		return "INVALID_RESULT"
	}
	switch raw {
	case "EMPTY", "UNAVAILABLE", "UNSUPPORTED", "DENIED", "TIMEOUT", "LOCKED",
		"AMBIGUOUS", "CHANGED", "VOLATILE", "INVALID", "UNCONFIRMED", "CALL", "RANGE_STATE", "RANGE_FRAMEWORK":
		return raw
	}
	if strings.HasPrefix(raw, "RANGES ") {
		return "UNPARSED"
	}
	return "BAD_FRAME"
}

func avdRangeReference(t *testing.T, dir string) (string, string) {
	t.Helper()
	dex := dir + "/bin/probe.dex"
	if !usbDexOK(dex) {
		t.Fatal("invalid AVD diagnostic helper")
	}
	ctx, done := context.WithTimeout(t.Context(), 4200*time.Millisecond)
	defer done()
	cmd := hardenCmd(exec.CommandContext(ctx, "/system/bin/app_process", "/", "io.hnc.avd.PolicyProbe", "ranges"))
	cmd.Env = append(hubSanitizedAndroidEnv(), "CLASSPATH="+dex, "HNC_KVM=test")
	cmd.WaitDelay = 250 * time.Millisecond
	data, over, err := safeexec.Capture(ctx, cmd, 96, false)
	if ctx.Err() != nil {
		return "TIMEOUT", ""
	}
	line, ok := strings.CutSuffix(string(data), "\n")
	if err != nil || over || !ok {
		return "PROBE_ERROR", ""
	}
	switch line {
	case "EMPTY", "UNSUPPORTED", "SERVICE_ERROR", "NO_RESULT", "BAD_SIGNATURE", "BAD_API",
		"BAD_SLOT", "BAD_ROWS", "LOCKED", "PROBE_ERROR", "DENIED", "FRAMEWORK_NULL",
		"GET_FAILED", "SERVICE_STATE", "BAD_ARGUMENT", "BINDER_FAILED":
		return line, ""
	}
	if digest, ok := strings.CutPrefix(line, "TABLE "); ok && validCardBinding(digest) {
		return "TABLE", digest
	}
	return "BAD_FRAME", ""
}

// This fixture has one virtual SIM. Assertions about active and default are
// independent, and apply to this guest only. Devices can legitimately differ.
func avdCards(t *testing.T, c *radioTrialController, level, initial int) cardFrame {
	t.Helper()
	start := time.Now()
	raw := c.bridge(t.Context(), "READ")
	if level < 31 {
		if raw != "LEGACY" {
			t.Fatal("legacy API unexpectedly exposed USER policy or failed to load RadioCards")
		}
		return cardFrame{}
	}
	frame, ok := parseCardFrame(raw)
	if !ok {
		// Never log the raw frame or an unrecognized return value.
		switch raw {
		case "DENIED", "CALL", "LOCKED", "LEGACY", "UNAVAILABLE", "AMBIGUOUS", "CHANGED",
			"MASK_INVALID", "UNSUPPORTED", "VOLATILE", "INVALID", "TIMEOUT", "UNCONFIRMED":
			t.Fatalf("RadioCards READ failed with %s", raw)
		default:
			t.Fatal("RadioCards READ returned an invalid frame")
		}
	}
	first, other := frame.slots[0], frame.slots[1]
	t.Logf("RadioCards active1=%t default1=%t guard=%s first_known=%t second_absent=%t elapsed=%v",
		frame.active == 1, frame.preferred == 1, frame.guard, first.binding != "", other.issue == "ABSENT", time.Since(start))
	if frame.active != 1 {
		t.Error("active data slot differs from the guest readiness check")
	}
	if frame.preferred != 1 {
		t.Error("default data slot differs from the guest readiness check")
	}
	if frame.guard != "OK" {
		t.Error("expected idle unlocked owner and typed interface on AOSP")
	}
	if first.binding == "" || radioComparable(first.mask)&(radioLTE|radioNR) != initial&(radioLTE|radioNR) {
		t.Errorf("first slot does not match command preference, issue=%s", first.issue)
	}
	if other.issue != "ABSENT" {
		t.Errorf("unexpected second subscription in single-SIM guest, issue=%s", other.issue)
	}
	return frame
}

func avdPreference(t *testing.T, s *server, op string, cards cardFrame) radioPreferenceStatus {
	t.Helper()
	// Call the handler directly so it owns the normal 18s deadline.
	body := `{"op":"check"}`
	if op == "state" {
		body = `{"op":"state"}`
	} else if op != "check" {
		t.Fatal("invalid AVD operation")
	}
	req := httptest.NewRequest("POST", "/api/radio/preference", strings.NewReader(body))
	req.RemoteAddr = "127.0.0.1:54321"
	w := httptest.NewRecorder()
	start := time.Now()
	s.changeRadioPreference(w, req)
	for _, slot := range cards.slots {
		if slot.binding != "" && strings.Contains(w.Body.String(), slot.binding) {
			t.Fatal("private binding escaped in the preference response")
		}
	}
	var reply struct {
		OK         bool                  `json:"ok"`
		Preference radioPreferenceStatus `json:"preference"`
	}
	if json.Unmarshal(w.Body.Bytes(), &reply) != nil {
		t.Fatal("invalid preference response")
	}
	v := reply.Preference
	t.Logf("%s HTTP %d preference=%s elapsed=%v", op, w.Code, v.State, time.Since(start))
	if v.CanTrial || v.CanVerify || v.CanKeep || v.CanRestore || v.Token != "" || s.radioTrial.trial != nil {
		t.Fatal("unexpected global write capability or pending trial")
	}
	if w.Code != 200 || !reply.OK {
		t.Fatal("production preference read failed")
	}
	return v
}

func avdCompareCards(t *testing.T, v radioPreferenceStatus, expected cardFrame, state bool) {
	t.Helper()
	if v.Cards == nil || v.Cards.Active != expected.active || v.Cards.Default != expected.preferred {
		t.Fatal("missing or inconsistent data card roles in HTTP response")
	}
	a, b := v.Cards.Slots[0], v.Cards.Slots[1]
	mask := radioComparable(expected.slots[0].mask)
	if a.State != "known" || !a.Known || a.Slot != 1 || a.LTE != (mask&radioLTE != 0) || a.NR != (mask&radioNR != 0) ||
		!v.Known || v.Slot != 1 || v.NRAllowed != a.NR {
		t.Error("first card HTTP state disagrees with the typed bridge")
	}
	if b.State != "absent" || b.Known || b.Slot != 2 || b.LTE || b.NR || b.Token != "" {
		t.Error("unexpected second card data or ticket")
	}
	if !state && (!v.Check.Typed || !v.Check.Idle || v.Check.Slots[0] != a.radioSlotPreference ||
		v.Check.Slots[1] != b.radioSlotPreference) {
		t.Error("diagnostic card rows differ from the checked slots")
	}
	// A state read may offer a slot ticket only when the original USER
	// mask permits LTE. Never redeem a ticket, including on API 36/37.
	if state && mask&radioLTE != 0 {
		if v.State != "ready" || len(a.Token) != 32 {
			t.Error("missing slot-specific offer for the LTE-capable guest")
		}
	} else if v.State != "readonly" || a.Token != "" {
		t.Error("unexpected ticket on diagnostic or non-LTE data")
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
