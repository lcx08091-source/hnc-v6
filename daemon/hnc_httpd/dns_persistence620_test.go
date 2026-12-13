package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDNSTKInvalidConfig620(t *testing.T) {
	for _, raw := range []string{"{", "null", "[]", "{\"enabled\":null}", "{\"upstream\":\"example.invalid\"}", "{\"enabled\":true,\"block_mode\":\"invalid\"}"} {
		t.Run(raw, func(t *testing.T) {
			h := dnsActive620(t)
			h.conf(raw)
			r := actionDNSTakeoverSet(h.s, map[string]string{"log_redact": "true"})
			if r.OK || r.Steps["config"] == actionStepVerified {
				t.Errorf("invalid config accepted: %+v", r)
			}
			if b, e := os.ReadFile(dnsTKPath(h.dir)); e != nil || string(b) != raw {
				t.Errorf("invalid config overwritten: %s %v", b, e)
			}
			h.tk.tick()
			m := dnsSnapshot620(t, h)
			if h.present || h.tk.fwd != nil || m["state"] != "error" || m["last_error"] == "" || m["config_valid"] != false || h.tk.shouldStandbySleep(Activity{Level: lvlHotspotOff}) {
				t.Errorf("invalid runtime status: %+v", m)
			}
			h.conf("{\"enabled\":true}")
			h.tk.tick()
			if st, on := h.state(); !on || st != "active" {
				t.Error("did not recover on valid replacement")
			}
		})
	}
}

func TestDNSTKConfigMerge620(t *testing.T) {
	h := newTKHarness(t)
	h.conf("{\"enabled\":false,\"future\":{\"k\":19},\"upstream\":\"10.10.10.10\"}")
	r := actionDNSTakeoverSet(h.s, map[string]string{"upstream": "auto", "log_redact": "1"})
	if !r.OK || r.Status != actionStatusVerified || r.Steps["config"] != actionStepVerified {
		t.Fatalf("unexpected action: %+v", r)
	}
	var m map[string]any
	b, e := os.ReadFile(dnsTKPath(h.dir))
	if e != nil || json.Unmarshal(b, &m) != nil || m["future"] == nil || m["upstream"] != nil || m["log_redact"] != true {
		t.Errorf("did not preserve unknown fields/clear upstream: %q", b)
	}
	if old := b; len(old) > 0 {
		tx := filepath.Join(h.dir, "data", backupTxnDir)
		if e := os.Mkdir(tx, 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(filepath.Join(tx, backupTxnMarker), []byte("pending"), 0600); e != nil {
			t.Fatal(e)
		}
		if r := actionDNSTakeoverSet(h.s, map[string]string{"log_redact": "0"}); r.OK {
			t.Error("overwrote unfinished restore")
		}
		if now, e := os.ReadFile(dnsTKPath(h.dir)); e != nil || string(now) != string(old) {
			t.Error("restore target changed")
		}
	}
}

func TestDNSTKRedactionBoundary620(t *testing.T) {
	h := dnsActive620(t)
	if r := actionDNSTakeoverSet(h.s, map[string]string{"log_queries": "true"}); !r.OK {
		t.Fatal(r)
	}
	entry := dnsLogEntry{Ts: time.Now().UnixMilli(), QName: "private.example.org", Answers: []string{"192.0.2.1"}}
	h.tk.onLog(entry)
	if len(h.tk.ring.latest("", 5)) != 1 {
		t.Fatal("fixture missing")
	}
	if r := actionDNSTakeoverSet(h.s, map[string]string{"log_redact": "true"}); !r.OK {
		t.Fatal(r)
	}
	h.tk.onLog(entry)
	for _, logAPI := range []bool{false, true} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/api/dns", nil)
		if logAPI {
			h.s.apiDNSLog(w, req)
		} else {
			h.s.apiDNS(w, req)
		}
		if text := w.Body.String(); strings.Contains(text, entry.QName) || strings.Contains(text, entry.Answers[0]) || !strings.Contains(text, "example.org") {
			t.Errorf("redaction leaked historical data: %s", text)
		}
	}
	if r := actionDNSTakeoverSet(h.s, map[string]string{"enabled": "false"}); !r.OK {
		t.Fatal(r)
	}
	h.tk.onLog(entry)
	if len(h.tk.ring.latest("", 5)) != 0 {
		t.Error("disabled capture retained or accepted query")
	}
}

func TestDNSTKLogBoundary620(t *testing.T) {
	now := time.Now()
	for _, kind := range []string{"file symlink", "directory symlink", "hardlink", "oversize"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			sub := filepath.Join(dir, "dns")
			target := filepath.Join(dir, "dummy")
			if e := os.WriteFile(target, nil, 0600); e != nil {
				t.Fatal(e)
			}
			name := dnsLogFileName(now)
			p := filepath.Join(sub, name)
			if kind == "directory symlink" {
				if e := os.Symlink(dir, sub); e != nil {
					t.Fatal(e)
				}
				target = filepath.Join(dir, name)
			} else if e := os.Mkdir(sub, 0700); e != nil {
				t.Fatal(e)
			}
			switch kind {
			case "file symlink":
				if e := os.Symlink(target, p); e != nil {
					t.Fatal(e)
				}
			case "hardlink":
				if e := os.Link(target, p); e != nil {
					t.Fatal(e)
				}
			case "oversize":
				if e := os.WriteFile(p, nil, 0600); e != nil {
					t.Fatal(e)
				}
				if e := os.Truncate(p, dnsTKLogMaxBytes-2); e != nil {
					t.Fatal(e)
				}
			}
			w := newDNSLogWriter(sub)
			w.push(dnsLogEntry{Ts: now.UnixMilli(), QName: "example.org"})
			w.close()
			if st, e := os.Stat(target); e == nil && st.Size() != 0 {
				t.Errorf("log escaped approved regular file: %d bytes", st.Size())
			}
			if kind == "oversize" {
				if st, e := os.Stat(p); e != nil || st.Size() != dnsTKLogMaxBytes-2 {
					t.Error("did not respect daily cap")
				}
			}
		})
	}
}
