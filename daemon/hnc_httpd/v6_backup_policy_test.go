package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestBackupPolicyRejectsUnreadableConfig(t *testing.T) {
	for _, tc := range []struct{ label, name, bad, healthy string }{
		{"mode", "dns_takeover.json", `{"block_mode":"typo"}`, `{"block_mode":"zero"}`},
		{"mode_case_conflict", "dns_takeover.json", `{"block_mode":"nxdomain","BLOCK_MODE":"typo"}`, `{"block_mode":"zero"}`},
		{"score_case_conflict", "rmac_policy.json", `{"auto_inherit":true,"auto_inherit_score":65,"AUTO_INHERIT_SCORE":64}`, `{"auto_inherit":false}`},
		{"upstream", "dns_takeover.json", `{"upstream":"192.0.2.1:99999"}`, `{"upstream":"auto"}`},
		{"null", "dns_takeover.json", `{"log_queries":null}`, `{"enabled":false}`},
		{"legacy_case_null", "dns_takeover.json", `{"Log_QUERIES":null}`, `{"enabled":false}`},
		{"inherit_case_null", "rmac_policy.json", `{"AUTO_INHERIT":null}`, `{"auto_inherit":true}`},
		{"score", "rmac_policy.json", `{"auto_inherit":true,"auto_inherit_score":64}`, `{"auto_inherit":false,"auto_inherit_score":90}`},
		{"type", "rmac_policy.json", `{"auto_inherit":"yes"}`, `{"auto_inherit":false}`},
	} {
		t.Run(tc.label, func(t *testing.T) {
			src, dst := t.TempDir(), t.TempDir()
			mmWrite(t, src, "data/"+tc.name, tc.bad)
			if _, err := ExportBackupBundle(src); err == nil || !strings.Contains(err.Error(), tc.name) {
				t.Errorf("export %s: %v", tc.name, err)
			}
			const oldRules = `{"devices":{},"quic_block":true}`
			mmWrite(t, dst, "data/"+tc.name, tc.healthy)
			mmWrite(t, dst, "data/rules.json", oldRules)
			bundle := filterBundle(t, map[string]string{tc.name: tc.bad, "rules.json": `{"devices":{}}`})
			if files, err := RestoreBackupBundle(dst, bundle); err == nil || !strings.Contains(err.Error(), tc.name) || len(files) != 0 {
				t.Errorf("restore %s: files=%v err=%v", tc.name, files, err)
			}
			if filterRead(t, filepath.Join(dst, "data", tc.name)) != tc.healthy || filterRead(t, rulesFilePath(dst)) != oldRules {
				t.Fatal("rejected restore changed local configuration")
			}
		})
	}
}

func TestBackupPolicyLegacyRoundTrip(t *testing.T) {
	for _, tc := range []struct{ dns, rmac string }{
		{`{"block_mode":"","extra":1,"upstream":"AUTO"}`, `{"auto_inherit":true,"auto_inherit_score":0,"extra":1}`},
		{`{"BLOCK_MODE":"zero","block_mode":"zero"}`, `{"AUTO_INHERIT":true,"auto_inherit":true,"auto_inherit_score":65}`},
		{`{"block_mode":"zero","future":null}`, `{"auto_inherit":true,"future":null}`},
		{`{"block_mode":"nxdomain"}`, `{"auto_inherit":true,"auto_inherit_score":65}`},
		{`{"block_mode":"zero"}`, `{"auto_inherit":false,"auto_inherit_score":64}`},
	} {
		src, dst := t.TempDir(), t.TempDir()
		mmWrite(t, src, "data/dns_takeover.json", tc.dns)
		mmWrite(t, src, "data/rmac_policy.json", tc.rmac)
		bundle := policyBundle(t, src)
		if _, err := RestoreBackupBundle(dst, bundle); err != nil {
			t.Fatal(err)
		}
		if _, _, err := readDNSTKConf(dst); err != nil {
			t.Fatal(err)
		}
		if _, _, err := readRMACFile(dst, false); err != nil {
			t.Fatal(err)
		}
		got := policyBundle(t, dst)
		if string(got.Files["dns_takeover.json"]) != tc.dns || string(got.Files["rmac_policy.json"]) != tc.rmac {
			t.Errorf("legacy configuration changed: %s %s", got.Files["dns_takeover.json"], got.Files["rmac_policy.json"])
		}
	}
}

func TestBackupLegacyPolicyEdit(t *testing.T) {
	for _, tc := range []struct{ file, body, field, next, action string }{
		{"dns_takeover.json", `{"UPSTREAM":"192.0.2.1","extra":42}`, "upstream", "auto", "dns_takeover_set"},
		{"rmac_policy.json", `{"AUTO_INHERIT":true,"extra":42}`, "auto_inherit", "false", "rmac_policy_set"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			s, mux := newRestoreTarget(t)
			cleanupRMAC620(t, s)
			mmWrite(t, s.hncDir, "bin/dns_takeover.sh", "[ \"$1\" = remove ] || exit 2\necho DNSTK=off\n")
			b := filterBundle(t, map[string]string{tc.file: tc.body})
			if w := doV6JSONReq(t, mux, "POST", "/api/backup", restoreJSON(t, b)); w.Code != 200 {
				t.Fatal(w.Body)
			}
			req := actionReq{Action: tc.action, Params: map[string]string{tc.field: tc.next}}
			if w := doV6JSONReq(t, mux, "POST", "/api/action", restoreJSON(t, req)); w.Code != 200 {
				t.Fatal(w.Body)
			}
			edited := policyBundle(t, s.hncDir)
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(edited.Files[tc.file], &fields); err != nil {
				t.Fatal(err)
			}
			if fields[strings.ToUpper(tc.field)] != nil || string(fields["extra"]) != "42" {
				t.Fatal(string(edited.Files[tc.file]))
			}
			if tc.field == "upstream" {
				if cfg, _, err := readDNSTKConf(s.hncDir); err != nil || cfg.Upstream != "" {
					t.Fatalf("DNS upstream not reset: %v %v", cfg, err)
				}
			} else if cfg, _, err := readRMACFile(s.hncDir, true); err != nil || cfg.AutoInherit {
				t.Fatalf("automatic inheritance not disabled: %v %v", cfg, err)
			}
		})
	}
}
