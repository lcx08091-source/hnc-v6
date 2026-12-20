package main

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"

	"hnc_httpd/internal/qmibands"
)

func TestRadioAccessProtocol630(t *testing.T) {
	const valid = "HNC-POLICY-1 2 LTE_NR LTE DENIED"
	got := decodeRadioAccess(valid+"\n", true)
	if got != (radioAccess{State: "sampled", Slot: 2, RAF: "LTE_NR", User: "LTE", Carrier: "DENIED"}) {
		t.Fatal(got)
	}
	for _, raw := range []string{"", valid + " ", valid + "\nprivate", valid + "\n\n", valid + "\r", valid + " 0", strings.Replace(valid, "2", "0", 1),
		strings.Replace(valid, "2", "01", 1), strings.Replace(valid, "2", "3", 1), strings.Replace(valid, "LTE_NR", "1234", 1),
		strings.Replace(valid, "DENIED", "n78", 1), strings.Repeat("x", 129), "DENIED"} {
		if a := decodeRadioAccess(raw, true); a != (radioAccess{State: "unconfirmed"}) {
			t.Fatalf("bad frame usable: %v", a)
		}
	}
	for _, raw := range []string{"LOCKED", "CHANGED", "CALL", "DENIED", "UNSUPPORTED", "UNCONFIRMED"} {
		if got := decodeRadioAccess(raw+"\n", false); got.State != strings.ToLower(raw) || got.Slot != 0 {
			t.Fatal(got)
		}
	}
	if got := decodeRadioAccess(valid, false); got.State != "unconfirmed" {
		t.Fatal(got)
	}
	err := exec.Command(testShellBin(), "-c", "exit 1").Run()
	if !onlyRadioExit(errors.Join(err), 1) || onlyRadioExit(err, 255) || onlyRadioExit(errors.Join(err, errors.New("pipe broken")), 1) {
		t.Fatal("exit code masked an independent pipe error")
	}
}

func TestRadioCapabilitiesPlatform630(t *testing.T) {
	for _, tc := range []struct{ manufacturer, hardware, platform string }{
		{"QTI", "qcom", "qualcomm"}, {"Qualcomm", "qcom", "qualcomm"},
		{"MediaTek", "mt6991", "mediatek"}, {"MTK", "MTK", "mediatek"},
		{"QTI", "mt6991", "unknown"}, {"MediaTek", "qcom", "unknown"}, {"", "qcom", "unknown"},
		{"Other", "other", "unknown"}, {"qti\nunknown", "qcom", "unknown"}, {"MediaTek", "mt456x", "unknown"},
	} {
		calls, reads := 0, 0
		access := func(context.Context) radioAccess {
			return decodeRadioAccess("HNC-POLICY-1 1 LTE_NR LTE_NR UNKNOWN", true)
		}
		read := func(_ context.Context, cmd string, argv ...string) (string, error) {
			if cmd != "getprop" || len(argv) != 1 {
				t.Fatalf("unexpected query %v %v", cmd, argv)
			}
			reads++
			switch argv[0] {
			case "ro.soc.manufacturer":
				return tc.manufacturer, nil
			case "ro.hardware":
				return tc.hardware, nil
			default:
				t.Fatalf("unexpected property %s", argv[0])
				return "", nil
			}
		}
		bands := func(context.Context) radioBandReport {
			calls++
			return radioBandReport{Hardware: qmibands.Observed, LTE: []int{1, 5, 66}, Policy: qmibands.Ambiguous}
		}
		s := observeRadioCapabilities(t.Context(), access, read, bands)
		if s.Platform != tc.platform || s.Access.Slot != 1 || s.Access.Carrier != "UNKNOWN" || reads != 2 || calls > 1 ||
			(s.Bands != nil) != (tc.platform == "qualcomm") || (s.Bands == nil) != (calls == 0) {
			t.Fatalf("%v -> %+v (%d/%d)", tc, s, calls, reads)
		}
	}
	for _, state := range []string{"changed", "denied", "unsupported", "locked", "call", "timeout", "unconfirmed"} {
		s := observeRadioCapabilities(t.Context(), func(context.Context) radioAccess { return radioAccess{State: state} }, nil, nil)
		if s.Access.State != state || s.Platform != "unknown" || s.Bands != nil {
			t.Fatal(s)
		}
	}
}

func TestRadioBandProcess630(t *testing.T) {
	// Fixed fixtures, no QRTR sockets. An exit failure, extra data or a
	// blocked process must never qualify the child output as an observation.
	const valid = `{"hardware":"observed","lte":[1,3,66],"nr":[41,78],"policy":"observed","lte_policy":true,"sa_policy":true,"nsa_policy":false}`
	if r := decodeRadioBands([]byte(valid)); r.Hardware != qmibands.Observed || len(r.LTE) != 3 || len(r.NR) != 2 || !r.SAPolicy || r.NSAPolicy {
		t.Fatal(r)
	}
	for _, raw := range []string{valid + valid, `{"hardware":"observed","policy":"observed"}`,
		strings.Replace(valid, "41,78", "78,41", 1), strings.Replace(valid, "41,78", "78,78", 1),
		strings.Replace(valid, "1,3,66", "1,3,257", 1), strings.Replace(valid, "41,78", "0,78", 1),
		strings.Replace(valid, `"lte":`, `"sub":1234,"lte":`, 1), strings.Replace(valid, "observed", "denied", 1),
		strings.Replace(valid, `"policy":"observed"`, `"policy":"invalid"`, 1),
		strings.Replace(valid, "observed", "unknown-code", 1),
	} {
		if r := decodeRadioBands([]byte(raw)); r.Hardware != qmibands.Invalid || len(r.LTE)+len(r.NR) > 0 || r.LTEPolicy || r.SAPolicy {
			t.Fatal(r)
		}
	}
	for _, tc := range []struct {
		script string
		state  qmibands.State
	}{
		{`printf "%s" "$1"; echo private >&2`, qmibands.Observed},
		{`printf "%s" "$1";exit 1`, qmibands.Unavailable},
		{`printf "%s" "$1";printf "%5000s" x`, qmibands.Unavailable},
		{`printf "%s" "$1";exec sleep 30`, qmibands.Timeout},
	} {
		ctx, done := context.WithTimeout(t.Context(), 750*time.Millisecond)
		start := time.Now()
		r := collectRadioBands(ctx, func(hard context.Context) *exec.Cmd {
			return exec.CommandContext(hard, testShellBin(), "-c", tc.script, "test", valid)
		})
		done()
		if r.Hardware != tc.state || time.Since(start) > 3*time.Second {
			t.Fatalf("%s %+v elapsed %v", tc.script, r, time.Since(start))
		}
	}
}

func TestRadioCapabilitiesEndpoint630(t *testing.T) {
	const path = "/api/radio/capabilities"
	s := notifServer621(t)
	h := s.handler()
	calls := 0
	a := &s.radioAPI
	a.capabilitiesHook = func(ctx context.Context) radioCapabilities {
		calls++
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("unbounded request")
		}
		return radioCapabilities{
			Access:   decodeRadioAccess("HNC-POLICY-1 2 LTE_NR LTE DENIED", true),
			Platform: "qualcomm", Bands: &radioBandReport{Hardware: qmibands.Observed, NR: []int{78}, Policy: qmibands.Ambiguous},
		}
	}
	request := func(raw string) *http.Request { return notifReq621("POST", path, raw) }
	for _, raw := range []string{"[]", "null", "{}{}", `{"slot":0}`, `{"enable":true}`, `{"cmd":null}`} {
		if w := featureResponse630(h, request(raw)); w.Code != 400 || calls != 0 {
			t.Fatal(w.Code, w.Body, calls)
		}
	}
	if w := featureResponse630(h, notifReq621("GET", path, "")); w.Code < 400 || calls != 0 {
		t.Fatal(w.Code, w.Body)
	}
	for _, busy := range []string{"trial", "survey", "assessment", "failed", "canceled"} {
		r := request("{}")
		switch busy {
		case "trial":
			s.radioTrial.trial = &radioPending{}
		case "survey":
			a.preferenceMu.Lock()
		case "assessment":
			a.assessmentMu.Lock()
		case "failed":
			s.radioTrial.loadFailed = true
		case "canceled":
			ctx, done := context.WithCancel(r.Context())
			done()
			r = r.WithContext(ctx)
		}
		w := featureResponse630(h, r)
		switch busy {
		case "trial":
			s.radioTrial.trial = nil
		case "survey":
			a.preferenceMu.Unlock()
		case "assessment":
			a.assessmentMu.Unlock()
		case "failed":
			s.radioTrial.loadFailed = false
		}
		if w.Code < 400 || calls != 0 {
			t.Fatal(busy, w.Code, w.Body, calls)
		}
	}
	w := featureResponse630(h, request("{}"))
	var res struct {
		OK   bool              `json:"ok"`
		Caps radioCapabilities `json:"capabilities"`
	}
	if w.Code != 200 || calls != 1 || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") ||
		json.Unmarshal(w.Body.Bytes(), &res) != nil || !res.OK || res.Caps.Access.Slot != 2 || res.Caps.Access.Carrier != "DENIED" ||
		res.Caps.Bands == nil || res.Caps.Bands.Policy != qmibands.Ambiguous || !strings.Contains(w.Body.String(), `"nr":[78]`) || !strings.Contains(w.Body.String(), `"lte":[]`) {
		t.Fatal(w.Code, w.Header(), w.Body)
	}
	if w := featureResponse630(h, request("{}")); w.Code != 429 || calls != 1 {
		t.Fatal(w.Code, w.Body, calls)
	}
	a.nextCapabilities = time.Time{}
	ctx, cancel := context.WithCancel(t.Context())
	a.capabilitiesHook = func(ctx context.Context) radioCapabilities {
		cancel()
		return radioCapabilities{Access: radioAccess{State: "sampled", Slot: 1}}
	}
	w = featureResponse630(h, request("{}").WithContext(ctx))
	if w.Code < 400 || strings.Contains(w.Body.String(), "sampled") {
		t.Fatal("late result", w.Code, w.Body)
	}
}
