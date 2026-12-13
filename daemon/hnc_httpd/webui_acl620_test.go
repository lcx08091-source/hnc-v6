package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWebUIACL620Readback(t *testing.T) {
	for _, v := range []struct{ scenario, body, expected string }{
		{"ok", "echo 'WEBUI_GUARD=applied mode=allowlist entries=1 v6=1'", "verified"},
		{"noV6", "echo 'WEBUI_GUARD=applied mode=allowlist entries=1 v6=0'", "verified"},
		{"silent", "exit 0", "partial"},
		{"failed", "echo 'WEBUI_GUARD=failed v6';exit 14", "partial"},
		{"partial", "echo 'WEBUI_GUARD=partial mode=allowlist entries=1 v6=0';exit 8", "partial"},
		{"wrongMode", "echo 'WEBUI_GUARD=applied mode=all entries=1 v6=1'", "partial"},
		{"wrongCount", "echo 'WEBUI_GUARD=applied mode=allowlist entries=0 v6=1'", "partial"},
		{"stale", "echo '{\"mode\":\"local_only\",\"macs\":[]}' > \"$HNC_DIR/data/webui_access.json\"\necho 'WEBUI_GUARD=applied mode=allowlist entries=1 v6=1'", "failed"},
	} {
		t.Run(v.scenario, func(t *testing.T) {
			dir := t.TempDir()
			writeFileT(t, filepath.Join(dir, "bin", "webui_guard.sh"), v.body+"\n")
			s := newServer(dir)
			resp := actionWebUIAccessSet(s, map[string]string{"mode": "allowlist", "macs": "192.0.2.7", webuiClientIPParam: "127.0.0.1"})
			if resp.OK != (v.expected != "failed") || resp.Status != v.expected {
				t.Fatalf("wrong state: %+v", resp)
			}
			if resp.OK {
				c := webuiAccessForConfig(dir)
				if !c.ConfigValid || c.Mode != "allowlist" || len(c.Macs) != 1 || c.Macs[0] != "192.0.2.7" || resp.Steps["http"] != "verified" ||
					(resp.Steps["firewall"] == "verified") != (v.expected == "verified") {
					t.Fatalf("contract mismatch config=%+v response=%+v", c, resp)
				}
			}
		})
	}
}
func TestWebUIACL620Storage(t *testing.T) {
	for _, reason := range []string{"atomic", "pending", "symlink", "parent", "duplicate", "wrongCase", "null", "unknown", "oneInvalid", "many", "malformed", "oversize"} {
		t.Run(reason, func(t *testing.T) {
			dir := t.TempDir()
			path := webuiAccessPath(dir)
			const raw = `{"mode":"all","macs":[]}`
			conf := raw
			switch reason {
			case "atomic":
				writeFileT(t, path, raw)
				st, err := os.Stat(path)
				if err != nil || loadWebUIAccess(dir).Mode != "all" {
					t.Fatal(err)
				}
				writeFileT(t, path+".new", strings.Replace(raw, "all", "bad", 1))
				if err := os.Chtimes(path+".new", st.ModTime(), st.ModTime()); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(path+".new", path); err != nil {
					t.Fatal(err)
				}
			case "pending":
				writeFileT(t, path, raw)
				tx := filepath.Join(dir, "data", backupTxnDir)
				if err := os.Mkdir(tx, 0700); err != nil {
					t.Fatal(err)
				}
				writeFileT(t, filepath.Join(tx, backupTxnMarker), "1\n")
			case "symlink":
				writeFileT(t, path+".other", raw)
				if err := os.Symlink(path+".other", path); err != nil {
					t.Fatal(err)
				}
			case "parent":
				tmp := t.TempDir()
				writeFileT(t, filepath.Join(tmp, filepath.Base(path)), raw)
				if err := os.Symlink(tmp, filepath.Dir(path)); err != nil {
					t.Fatal(err)
				}
			default:
				switch reason {
				case "duplicate":
					conf = `{"mode":"local_only","mode":"all"}`
				case "null":
					conf = `{"mode":"all","macs":null}`
				case "unknown":
					conf = `{"mode":"all","modes":"local_only"}`
				case "wrongCase":
					conf = `{"mode":"local_only","MODE":"all"}`
				case "oneInvalid":
					conf = `{"mode":"allowlist","macs":["192.0.2.7","invalid"]}`
				case "many":
					conf = `{"mode":"all","macs":[` + strings.Repeat(`"192.0.2.7",`, 33) + `"192.0.2.8"]}`
				case "malformed":
					conf = `{"mode":"all","macs":["192.0.2.1 192.0.2.7"]}`
				case "oversize":
					conf = raw + strings.Repeat(" ", 1<<18)
				}
				writeFileT(t, path, conf)
				if err := validateBackupFileSemantics("webui_access.json", []byte(conf)); err == nil {
					t.Error("invalid policy accepted in backup")
				}
			}
			if v := webuiAccessForConfig(dir); v.Mode != "local_only" || v.ConfigValid || v.Firewall != "" {
				t.Errorf("unreadable policy shown as valid: %+v", v)
			}
			if c := loadWebUIAccess(dir); c.Mode != webuiModeLocalOnly {
				t.Errorf("expected local_only for unavailable policy, got %+v", c.Mode)
			}
			switch reason {
			case "pending", "symlink", "parent":
				if err := saveWebUIAccess(dir, webuiAccessCfg{Mode: webuiModeLocalOnly}); err == nil {
					t.Error("unsafe write accepted")
				}
				if b, err := os.ReadFile(path); err != nil || string(b) != raw {
					t.Errorf("policy changed during recovery: %q %v", b, err)
				}
			}
		})
	}
}

func TestWebUIACL620Restore(t *testing.T) {
	for _, input := range []string{`{"mode":"local_only","mode":"all"}`, `{"mode":"allowlist","macs":["192.0.2.7","bad"]}`} {
		if src, err := canonicalCompactJSON([]byte(input)); err == nil && validateBackupFileSemantics("webui_access.json", src) == nil {
			t.Fatalf("ambiguous configuration survived restore checks: %s", input)
		}
	}
	dir := t.TempDir()
	if c := webuiAccessForConfig(dir); !c.ConfigValid || c.Mode != "all" {
		t.Fatal("first install changed defaults", c)
	}
	// 未知旧字段不会增加条目，也不会解除访问限制。
	writeFileT(t, webuiAccessPath(dir), `{"mode":"allowlist","allowed_macs":["aa:bb:cc:dd:ee:01"]}`)
	if c := webuiAccessForConfig(dir); !c.ConfigValid || len(c.Macs) != 0 || c.Mode != "allowlist" {
		t.Fatal("unrecognized fields granted access", c)
	}
}
