package main

// 所有副作用由 mmFixture 的假动作或临时目录日志代替。
import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func seedAuto620(t *testing.T, dir string, now time.Time) {
	t.Helper()
	macMergeMu.Lock()
	defer macMergeMu.Unlock()
	f := loadMacMergeFile(dir)
	f.Bootstrapped = true
	f.Profiles[mmOld] = &macProfile{FirstSeen: now.Unix() - 600, LastSeen: now.Unix() - 180, DHCPName: "Xiaoming-Mi-10", MDNSName: "Mi10-Xiaoming", DHCPFP: "1,3,6,15", OS: "Android"}
	f.Profiles[mmNew] = &macProfile{FirstSeen: now.Unix() - 10, LastSeen: now.Unix(), DHCPName: "Xiaoming-Mi-10", MDNSName: "Mi10-Xiaoming", DHCPFP: "1,3,6,15", OS: "Android", New: true}
	f.Suggestions[mmNew] = macMergeCandidates(f, mmNew, nil, now.Unix())
	if c := f.Suggestions[mmNew]; len(c) != 1 || c[0].Score != 93 {
		t.Fatalf("自动继承夹具没有得到预期的 93 分 %v", c)
	}
	if err := saveMacMergeFile(dir, f); err != nil {
		t.Fatal(err)
	}
}

func TestMAC620AutoRejectsDamagedPolicyAndSuggestions(t *testing.T) {
	for _, which := range []string{"rmac_policy.json", "rmac_guard_state.json", "mac_merge_suggestions.json"} {
		t.Run(which, func(t *testing.T) {
			dir, s, ops := mmFixture(t)
			now := time.Now()
			seedAuto620(t, dir, now)
			path := filepath.Join(dir, "data", which)
			filterWrite(t, path, "{")
			s.rmacReconcile(now)
			if which == "mac_merge_suggestions.json" {
				s.macMergeStep(now, map[string]*macObs{})
			}
			if len(ops.calls) != 0 || loadMACAliases(dir)[mmOld] != "" || filterRead(t, path) != "{" {
				t.Fatalf("damaged %s triggered inheritance / overwrite: %v", which, ops.calls)
			}
			if which == "rmac_policy.json" {
				if r := actionRMACPolicySet(s, map[string]string{"auto_inherit": "false"}); r.OK || filterRead(t, path) != "{" {
					t.Fatal("damaged policy overwritten", r)
				}
			}
		})
	}
}

func TestMAC620LegacyUnverifiedGuardPreservesManualRules(t *testing.T) {
	dir, s, _ := mmFixture(t)
	st := rmacStateFile{Version: 1, Guarded: map[string]rmacGuardEntry{
		mmOld:               {Mode: "quarantine", AppliedAt: 5},
		"11:22:33:44:55:66": {Mode: "limit", AppliedAt: 5},
		"11:22:33:44:55:67": {Mode: "quarantine", AppliedAt: 5},
	}}
	mmWrite(t, dir, "data/rmac_guard_state.json", st)
	before := filterRead(t, rulesFilePath(dir))
	s.rmacReconcile(time.Now())
	if filterRead(t, rulesFilePath(dir)) != before {
		t.Fatal("legacy state cleared manual rules")
	}
	current := loadRMACState(dir)
	if len(current.Guarded) != 2 || current.Guarded[mmOld].Mode != "quarantine" {
		t.Fatal("incorrect legacy residue", current.Guarded)
	}
	rr := httptest.NewRecorder()
	s.apiMacMerge(rr, httptest.NewRequest("GET", "/api/mac_merge", nil))
	var out map[string]any
	if json.Unmarshal(rr.Body.Bytes(), &out) != nil || out["legacy_guard_pending"] != float64(2) {
		t.Fatal(rr.Code, rr.Body.String())
	}
}

func TestMAC620AutoReportsPartialWithoutScriptDetails(t *testing.T) {
	dir, s, _ := mmFixture(t)
	now := time.Now()
	seedAuto620(t, dir, now)
	for _, d := range []string{"bin", "run"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0700); err != nil {
			t.Fatal(err)
		}
	}
	mmWrite(t, dir, "data/encdns.json", encdnsConf{Policy: "off", Devices: map[string]string{mmOld: "strict"}})
	writeStub(t, dir, "encdns_sync.sh", "echo private-upstream-message;exit 14\n")
	s.rmacReconcile(now)
	if loadMACAliases(dir)[mmOld] != mmNew {
		t.Fatal("expected alias")
	}
	text := filterRead(t, filepath.Join(dir, "run", "alerts.jsonl"))
	if !strings.Contains(text, "待核验") || strings.Contains(text, "private-upstream-message") {
		t.Fatal("auto status or privacy", text)
	}
}

func TestMAC620AutoReconnectIgnoresExplicitlyOffline(t *testing.T) {
	dir, s, _ := mmFixture(t)
	now := time.Now()
	if r := merge620(s); !r.OK {
		t.Fatal(r)
	}
	mmWrite(t, dir, "data/devices.json", map[string]any{mmOld: map[string]any{"ip": "192.168.43.10", "last_seen": now.Unix(), "online": false}})
	s.rmacReconcile(now)
	if loadMACAliases(dir)[mmOld] != mmNew {
		t.Fatal("offline lease triggered unmerge")
	}
}
