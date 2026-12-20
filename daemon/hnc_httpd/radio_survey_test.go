package main

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	surveyLTE     = "\nLTE 3 1750 0 1 1 -85 -11 10100"
	surveyNR      = "\nNR 0 625000 990 0 0 -98 -10 10100"
	surveySuccess = "HNC-CELL-1 refresh COMPLETE 2 10000 10200 2 0" + surveyLTE + surveyNR
	surveyURL     = "/api/radio/survey"
)

func TestRadioSurveyDecode630(t *testing.T) {
	// The same wire records as test/fixtures/radio_survey630.py.
	r, ok := decodeRadioSurvey(surveySuccess, "refresh", 10200*time.Millisecond)
	if !ok || !r.Available || r.State != "complete" || r.Slot != 2 || len(r.Networks) != 0 ||
		len(r.Serving) != 1 || len(r.Neighbors) != 1 || r.Ignored != 0 || r.Stale != 0 {
		t.Fatal(r)
	}
	c, n := r.Serving[0], r.Neighbors[0]
	if c.PCI != 0 || c.Band != "B3" || c.Role != "primary" || c.RSRP == nil || *c.RSRP != -85 ||
		n.PCI != 990 || n.Band != "" || n.Role != "neighbor" || n.Age == nil || *n.Age != 0 {
		t.Fatal(c, n)
	}
	p, ok := decodeRadioSurvey("HNC-CELL-1 scan PARTIAL 2 10000 26100 2 0"+surveyLTE+surveyNR, "scan", 27*time.Second)
	if !ok || !p.Available || p.State != "partial" || len(p.Serving)+len(p.Neighbors) != 0 ||
		len(p.Networks) != 2 || p.Networks[0].Role != "observed" || *p.Networks[0].Age != 16 {
		t.Fatal(p)
	}
	for _, body := range []string{
		"", surveySuccess + "\n", surveySuccess + surveyNR, surveySuccess + " private",
		strings.Replace(surveySuccess, "refresh", "scan", 1),
		strings.Replace(surveySuccess, "COMPLETE", "PARTIAL", 1),
		strings.Replace(surveySuccess, "COMPLETE 2", "COMPLETE 3", 1),
		strings.Replace(surveySuccess, "10200", "9999", 1),
		strings.Replace(surveySuccess, "10200", "13700", 1),
		strings.Replace(surveySuccess, "1750", "unknown", 1),
		strings.Replace(surveySuccess, "10100", "10100ms", 1),
		strings.Replace(surveySuccess, " -85 ", " -102004009776 ", 1),
		strings.Replace(surveySuccess, " 990 ", " -0 ", 1),
		strings.Replace(surveySuccess, " NR ", " OTHER ", 1) + "\x00",
		strings.Repeat("1", 9000),
	} {
		if got, ok := decodeRadioSurvey(body, "refresh", 10200*time.Millisecond); ok || got.Slot != 0 || got.Available {
			t.Fatalf("bad frame accepted: %.80q => %+v", body, got)
		}
	}
	if _, ok := decodeRadioSurvey(surveySuccess, "refresh", 14*time.Second); ok {
		t.Fatal("expired process response")
	}
}

func TestRadioSurveyOldAndConflicting630(t *testing.T) {
	for _, tc := range []struct {
		rows           string
		stale, ignored int
	}{
		{"", 0, 0},
		{strings.ReplaceAll(surveyLTE+surveyNR, "10100", "9999"), 2, 0},
		{strings.Replace(surveyNR, "10100", "10201", 1), 1, 0},
		{strings.Replace(surveyNR, "990", "1008", 1), 0, 1},
		{strings.Replace(surveyLTE, "1750 0", "1750 504", 1), 0, 1},
		{strings.Replace(surveyNR, "0 0 -98", "0 2147483647 -98", 1), 0, 1},
		{strings.Replace(surveyLTE, "1 1 -85", "0 1 -85", 1), 0, 1},
		{surveyLTE + strings.Replace(surveyLTE, "1 1 -85", "0 0 -85", 1), 0, 1},
		{surveyLTE + strings.Replace(surveyLTE, "3 1750", "2 1750", 1), 0, 1},
		{"\nLTE 0 0 0 1 1 2147483647 2147483647 10100", 0, 1},
	} {
		row := fmt.Sprintf("HNC-CELL-1 refresh COMPLETE 1 10000 10200 %d 0", strings.Count(tc.rows, "\n")) + tc.rows
		p, ok := decodeRadioSurvey(row, "refresh", 10200*time.Millisecond)
		if !ok || p.Available || p.Stale != tc.stale || p.Ignored != tc.ignored || len(p.Neighbors)+len(p.Serving) != 0 {
			t.Fatalf("%q %+v", tc.rows, p)
		}
	}
	raw := "HNC-CELL-1 refresh COMPLETE 1 10000 10200 2 0" + strings.NewReplacer("10100", "10200", "-98", "-102").Replace(surveyNR) + surveyNR
	got, ok := decodeRadioSurvey(raw, "refresh", 10200*time.Millisecond)
	if !ok || len(got.Neighbors) != 1 || *got.Neighbors[0].RSRP != -102 {
		t.Fatal(got)
	}
}

func FuzzRadioSurveyDecode(f *testing.F) {
	f.Add(surveySuccess)
	f.Add("HNC-CELL-1 refresh COMPLETE 2 10000 10200 0 0")
	f.Add("HNC-CELL-1 scan PARTIAL 1 10000 10200 1 0" + surveyNR)
	f.Fuzz(func(t *testing.T, data string) {
		for _, kind := range []string{"refresh", "scan"} {
			r, ok := decodeRadioSurvey(data, kind, 10200*time.Millisecond)
			if !ok {
				continue
			}
			n := len(r.Neighbors) + len(r.Serving) + len(r.Networks)
			if n > 64 || (n > 0) != r.Available || r.Slot < 1 || r.Slot > 2 ||
				kind == "scan" && n != len(r.Networks) || kind == "refresh" && len(r.Networks) > 0 {
				t.Fatal(r)
			}
		}
	})
}

func surveyCall(h http.Handler, body string) *httptest.ResponseRecorder {
	return featureResponse630(h, notifReq621("POST", surveyURL, body))
}

func prepareSurvey(t *testing.T, h http.Handler, kind string) string {
	t.Helper()
	w := surveyCall(h, `{"op":"prepare","kind":"`+kind+`"}`)
	var reply struct {
		Token string `json:"token"`
		Kind  string `json:"kind"`
	}
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store, no-cache, must-revalidate, max-age=0" || json.Unmarshal(w.Body.Bytes(), &reply) != nil ||
		len(reply.Token) != 32 || reply.Kind != kind {
		t.Fatal(w.Code, w.Body, w.Header())
	}
	return reply.Token
}

func ticketBody(op, ticket string) string {
	return fmt.Sprintf(`{"op":%q,"token":%q}`, op, ticket)
}

func TestRadioSurveyLocalConsent630(t *testing.T) {
	s := notifServer621(t)
	h := s.handler()
	calls := 0
	a := &s.radioAPI.survey
	a.runHook = func(ctx context.Context, kind string) (radioSurveyResult, string) {
		calls++
		if kind != "refresh" {
			return radioSurveyResult{}, "example-private-framework-error"
		}
		got, _ := decodeRadioSurvey(surveySuccess, kind, 10200*time.Millisecond)
		return got, ""
	}
	for _, body := range []string{`{}`, `null`, `{"op":"scan"}`, `{"op":"prepare"}`, `{"op":"run","kind":"scan"}`, `{"op":"run"}`,
		`{"op":"prepare","kind":"scan","sub":1}`, `{"op":"cancel","token":""}`,
		`{"op":"prepare","kind":"scan","kind":"refresh"}`, `{"op":"prepare","kind":"other"}`} {
		if w := surveyCall(h, body); w.Code != 400 || calls != 0 {
			t.Fatal(body, w.Code, w.Body)
		}
	}
	p := prepareSurvey(t, h, "scan")
	if w := surveyCall(h, ticketBody("cancel", p)); w.Code != 200 || calls != 0 {
		t.Fatal(w.Code, w.Body)
	}
	if w := surveyCall(h, ticketBody("run", p)); w.Code != 409 || calls != 0 {
		t.Fatal(w.Code, w.Body)
	}
	draft := prepareSurvey(t, h, "scan")
	a.expires = time.Now().Add(-time.Second)
	if w := surveyCall(h, ticketBody("run", draft)); w.Code != 409 || calls != 0 {
		t.Fatal(w.Code, w.Body)
	}
	draft = prepareSurvey(t, h, "scan")
	token := prepareSurvey(t, h, "refresh")
	if token == draft || calls != 0 {
		t.Fatal("duplicate ticket or prepare dispatched")
	}
	for _, op := range []string{"run", "cancel"} {
		if w := surveyCall(h, ticketBody(op, draft)); w.Code != 409 || calls != 0 {
			t.Fatal(op, w.Code, w.Body)
		}
	}
	w := surveyCall(h, ticketBody("run", token))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"pci":0`) || strings.Contains(w.Body.String(), token) ||
		w.Header().Get("Cache-Control") != "no-store, no-cache, must-revalidate, max-age=0" || calls != 1 {
		t.Fatal(w.Code, w.Body)
	}
	if w := surveyCall(h, ticketBody("run", token)); w.Code != 409 || calls != 1 {
		t.Fatal("replay", w.Code, w.Body)
	}
	if w := surveyCall(h, `{"op":"prepare","kind":"scan"}`); w.Code != 429 || calls != 1 {
		t.Fatal("missing cooldown", w.Code, w.Body)
	}
	a.next = time.Time{}
	token = prepareSurvey(t, h, "scan")
	w = surveyCall(h, ticketBody("run", token))
	if w.Code != 503 || strings.Contains(w.Body.String(), "private") || calls != 2 {
		t.Fatal(w.Code, w.Body)
	}
	a.next = time.Time{}
	if w := surveyCall(h, `{"op":"prepare","kind":"scan"}`); w.Code != 429 || calls != 2 {
		t.Fatal("failed scan retried", w.Code, w.Body)
	}
}

func TestRadioSurveyCancellation630(t *testing.T) {
	for _, stop := range []string{"cancel", "disconnect", "shutdown"} {
		t.Run(stop, func(t *testing.T) {
			s := notifServer621(t)
			h := s.handler()
			began := make(chan struct{})
			s.radioAPI.survey.runHook = func(ctx context.Context, kind string) (radioSurveyResult, string) {
				close(began)
				<-ctx.Done()
				// An uncooperative callback returns an old value after cancellation.
				r, _ := decodeRadioSurvey(surveySuccess, "refresh", 10200*time.Millisecond)
				return r, ""
			}
			ticket := prepareSurvey(t, h, "refresh")
			r := notifReq621("POST", surveyURL, ticketBody("run", ticket))
			client, cancel := context.WithCancel(r.Context())
			defer cancel()
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- featureResponse630(h, r.WithContext(client)) }()
			select {
			case <-began:
			case <-time.After(2 * time.Second):
				t.Fatal("operation not started")
			}
			for _, k := range []string{"quality", "preference", "assess"} {
				body := "{}"
				if k == "preference" {
					body = `{"op":"state"}`
				}
				w := featureResponse630(h, notifReq621("POST", "/api/radio/"+k, body))
				if w.Code != 409 {
					t.Fatal(k, w.Code, w.Body)
				}
			}
			if w := surveyCall(h, ticketBody("cancel", strings.Repeat("x", 32))); w.Code != 409 {
				t.Fatal(w.Code, w.Body)
			}
			switch stop {
			case "shutdown":
				s.beginShutdown()
			case "cancel":
				if w := surveyCall(h, ticketBody("cancel", ticket)); w.Code != 200 {
					t.Fatal(w.Code, w.Body)
				}
			default:
				cancel()
			}
			select {
			case w := <-done:
				if w.Code < 400 || strings.Contains(w.Body.String(), "pci") {
					t.Fatal(w.Code, w.Body)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("callback not cancelled")
			}
		})
	}
}

func TestRadioSurveyBusy630(t *testing.T) {
	s := notifServer621(t)
	h := s.handler()
	s.radioAPI.survey.runHook = func(context.Context, string) (radioSurveyResult, string) {
		t.Fatal("survey during recovery")
		return radioSurveyResult{}, ""
	}
	for _, apply := range []func(){
		func() { s.radioTrial.trial = &radioPending{} },
		func() { s.radioTrial.trial = nil; s.radioTrial.loadFailed = true },
		func() { s.radioTrial.loadFailed = false; s.radioTrial.stopping = true },
	} {
		apply()
		if w := surveyCall(h, `{"op":"prepare","kind":"refresh"}`); w.Code != 409 {
			t.Fatal(w.Code, w.Body)
		}
	}
}

func TestRadioSurveyProcess630(t *testing.T) {
	// Simulate a foreground child that must receive EOF even if the HTTP
	// request is lost. No real app_process or phone service is used.
	dir := t.TempDir()
	child := func(ctx context.Context, script string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, "sh", "-c", script)
		cmd.Dir = dir
		return cmd
	}
	if out, ok := surveyCommand(t.Context(), func(ctx context.Context) *exec.Cmd {
		return child(ctx, `echo private >&2; echo HNC`)
	}); !ok || out != "HNC" {
		t.Fatal(out, ok)
	}
	if out, ok := surveyCommand(t.Context(), func(ctx context.Context) *exec.Cmd {
		return child(ctx, `printf '%09000d' 1`)
	}); ok || out != "" {
		t.Fatal("oversized result accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan bool, 1)
	go func() {
		out, ok := surveyCommand(ctx, func(hard context.Context) *exec.Cmd {
			return child(hard, `touch ready; read -r x || touch cancelled; echo late`)
		})
		done <- out == "" && !ok
	}()
	started := time.Now()
	for {
		if _, err := os.Stat(filepath.Join(dir, "ready")); err == nil {
			break
		}
		if time.Since(started) > 3*time.Second {
			t.Fatal("child failed to start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("late result accepted")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancellation stalled")
	}
	if _, err := os.Stat(filepath.Join(dir, "cancelled")); err != nil {
		t.Fatal("no cancellation EOF")
	}
}

func TestRadioSurveyDeadline630(t *testing.T) {
	for _, tc := range []struct {
		kind, state string
		end, limit  int
		accepted    bool
	}{
		{"refresh", "COMPLETE", 16000, 16000, true},
		{"refresh", "COMPLETE", 16600, 16000, false},
		{"scan", "COMPLETE", 25000, 25000, true},
		{"scan", "COMPLETE", 25800, 25000, false},
		{"scan", "PARTIAL", 25800, 25000, true},
	} {
		raw := fmt.Sprintf("HNC-CELL-1 %s %s 2 10000 %d 2 0\nLTE 3 1750 0 1 1 -85 -11 %d\nNR 78 625000 990 0 0 -98 -10 %d", tc.kind, tc.state, tc.end, tc.limit, tc.limit+1)
		r, ok := decodeRadioSurvey(raw, tc.kind, time.Duration(tc.end)*time.Millisecond)
		if ok != tc.accepted || ok && (!r.Available || r.Stale != 1 || len(r.Networks)+len(r.Serving)+len(r.Neighbors) != 1) {
			t.Errorf("%s %s end %d: late callback or measurement accepted", tc.kind, tc.state, tc.end)
		}
	}
	// The WebUI contract intentionally uses a short simulated partial response.
	const frame = "HNC-CELL-1 scan PARTIAL 2 10000 10200 3 0\nLTE 3 1750 0 1 1 -85 -11 10100\nNR 78 625000 990 0 0 -98 -10 10100\nNR 78 625000 983 0 0 -76 -9 9000"
	if r, ok := decodeRadioSurvey(frame, "scan", 10200*time.Millisecond); !ok || r.State != "partial" || len(r.Networks) != 2 || r.Stale != 1 {
		t.Fatal("short partial results lost")
	}
}

func TestRadioSurveyBandConflictOrder630(t *testing.T) {
	// n77 and n78 overlap. A newer sample reporting no single band must not
	// erase the fact that two other records disagree on the band.
	rows := []string{
		"\nNR 77 625000 990 0 0 -98 -10 10100",
		"\nNR 0 625000 990 0 0 -99 -11 10200",
		"\nNR 78 625000 990 0 0 -96 -10 10300",
	}
	for _, kind := range []string{"scan", "refresh"} {
		header := "HNC-CELL-1 " + kind + " COMPLETE 1 10000 10400 "
		for _, order := range [][3]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
			frame := header + "3 0" + rows[order[0]] + rows[order[1]] + rows[order[2]]
			if r, ok := decodeRadioSurvey(frame, kind, 10400*time.Millisecond); !ok || r.Available || r.Ignored != 1 {
				t.Errorf("%s: conflict was lost in order %v", kind, order)
			}
		}
	}
	frame := "HNC-CELL-1 scan COMPLETE 1 10000 10400 2 0" + rows[0] + rows[1]
	if r, ok := decodeRadioSurvey(frame, "scan", 10400*time.Millisecond); !ok || len(r.Networks) != 1 || r.Networks[0].Band != "" {
		t.Fatal("filled a missing band from an older sample")
	}
}

type surveyReplyWriter struct {
	*httptest.ResponseRecorder
	onReply func()
}

func (w surveyReplyWriter) WriteHeader(code int) {
	w.onReply()
	w.ResponseRecorder.WriteHeader(code)
}

func TestRadioSurveyCancelDuringReply630(t *testing.T) {
	s := notifServer621(t)
	h := s.handler()
	s.radioAPI.survey.runHook = func(context.Context, string) (radioSurveyResult, string) {
		r, _ := decodeRadioSurvey(surveySuccess, "refresh", 10200*time.Millisecond)
		return r, ""
	}
	ticket := prepareSurvey(t, h, "refresh")
	cancelStatus := 0
	w := surveyReplyWriter{httptest.NewRecorder(), func() {
		cancelStatus = surveyCall(h, ticketBody("cancel", ticket)).Code
	}}
	s.handleRadioSurvey(w, notifReq621("POST", surveyURL, ticketBody("run", ticket)))
	if w.Code != 200 || cancelStatus != 409 {
		t.Fatalf("a cancellation was accepted after committing the result: reply=%d cancel=%d", w.Code, cancelStatus)
	}
}

func TestRadioSurveyCancelOnce630(t *testing.T) {
	s := notifServer621(t)
	h := s.handler()
	var ticket string
	s.radioAPI.survey.runHook = func(ctx context.Context, kind string) (radioSurveyResult, string) {
		for _, want := range []int{200, 409} {
			if got := surveyCall(h, ticketBody("cancel", ticket)); got.Code != want || ctx.Err() == nil {
				t.Fatalf("cancel got %d, want %d with context stopped", got.Code, want)
			}
		}
		r, _ := decodeRadioSurvey(surveySuccess, kind, 10200*time.Millisecond)
		return r, ""
	}
	ticket = prepareSurvey(t, h, "refresh")
	if got := surveyCall(h, ticketBody("run", ticket)); got.Code != 503 || strings.Contains(got.Body.String(), "pci") {
		t.Fatal("published a cancelled survey")
	}
}

// The passive parser and the Android callback now share the same identity
// checks. Do not turn a missing NR channel into a second service or hide a
// genuine LTE channel zero. Each measurement stays with its own callback.
func TestRadioSurveyIdentity630(t *testing.T) {
	r, ok := decodeRadioSurvey("HNC-CELL-1 refresh COMPLETE 1 10000 10200 3 0"+
		"\nNR 78 0 0 0 0 -55 -9 10100"+
		"\nLTE 1 0 0 1 1 -87 -13 10120"+
		"\nNR 78 631120 0 0 0 -90 -19 10140", "refresh", 10200*time.Millisecond)
	if !ok || !r.Available || len(r.Serving) != 1 || len(r.Neighbors) != 1 || r.Ignored != 1 {
		t.Fatalf("identity counts %+v", r)
	}
	a, b := r.Serving[0], r.Neighbors[0]
	if a.Band != "B1" || a.PCI != 0 || a.ARFCN != 0 || a.RSRP == nil || *a.RSRP != -87 || a.RSRQ == nil || *a.RSRQ != -13 ||
		b.Band != "n78" || b.PCI != 0 || b.ARFCN != 631120 || b.RSRP == nil || *b.RSRP != -90 || b.RSRQ == nil || *b.RSRQ != -19 {
		t.Fatalf("values mixed %v %v", a, b)
	}
}
