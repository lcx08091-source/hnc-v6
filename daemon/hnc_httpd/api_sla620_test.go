package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func slaRequest620(dir string) *httptest.ResponseRecorder {
	s := &server{hncDir: dir}
	w := httptest.NewRecorder()
	s.apiSLA(w, httptest.NewRequest("GET", "/api/sla", nil))
	return w
}
func slaDecode620(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var result map[string]any
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil {
		t.Fatalf("SLA response %d: %q", w.Code, w.Body.String())
	}
	return result
}

func TestSLAObservedAndUnknown620(t *testing.T) {
	dir := t.TempDir()
	run := filepath.Join(dir, "run")
	if err := os.Mkdir(run, 0700); err != nil {
		t.Fatal(err)
	}
	check := func(key string, want any) {
		t.Helper()
		if got, ok := slaDecode620(t, slaRequest620(dir))[key]; !ok || got != want {
			t.Errorf("%s=%v, want %v", key, got, want)
		}
	}
	check("qos_fallback_active", false)
	check("dpid_crash_recent", nil)
	check("dpid_restart_count", nil)
	f := func(name, val string) {
		if err := os.WriteFile(filepath.Join(run, name), []byte(val), 0600); err != nil {
			t.Fatal(err)
		}
	}
	f("tc_qos_fallback", "")
	check("qos_fallback_active", true)
	f("dpid.start_count", "0\n")
	check("dpid_restart_count", float64(0))
	for _, s := range []string{"-1\n", "bad", strings.Repeat(" ", 512) + "0\n"} {
		f("dpid.start_count", s)
		check("dpid_restart_count", nil)
	}
	f("dpid.crashflag", "")
	check("dpid_crash_recent", float64(0))
	now := time.Now().Unix()
	f("dpid.crashflag", fmt.Sprintf("%d\n%d\n", now-120, now))
	check("dpid_crash_recent", float64(1))
	for _, bad := range []string{"broken", fmt.Sprintf("%d\n", now+1000), strings.Repeat("1\n", 5000)} {
		f("dpid.crashflag", bad)
		check("dpid_crash_recent", nil)
	}
	f("other", "1")
	if err := os.Symlink("other", filepath.Join(run, "uplink_unsupported")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(run, "other"), filepath.Join(run, "uplink_fail_count")); err != nil {
		t.Fatal(err)
	}
	check("uplink_unsupported", nil)
	check("uplink_fail_count", nil)
}
func TestSLAReaderNonblocking620(t *testing.T) {
	for _, name := range []string{"dpid.crashflag", "dpid.start_count"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, "run"), 0700); err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(dir, "run", name)
			if err := syscall.Mkfifo(p, 0600); err != nil {
				t.Fatal(err)
			}
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- slaRequest620(dir) }()
			select {
			case w := <-done:
				res := slaDecode620(t, w)
				if res["dpid_crash_recent"] != nil || res["dpid_restart_count"] != nil {
					t.Errorf("FIFO returned a count: %+v", res)
				}
			case <-time.After(500 * time.Millisecond):
				if f, err := os.OpenFile(p, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
					_ = f.Close()
					<-done
				}
				t.Fatal("SLA blocked on special file")
			}
		})
	}
}
