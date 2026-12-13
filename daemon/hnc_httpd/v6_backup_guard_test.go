package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBackup620GuardNeedsReceipt(t *testing.T) {
	for _, tc := range []struct {
		mode, body string
		success    bool
	}{
		{"ok", "echo 'WEBUI_GUARD=applied mode=allowlist entries=1 v6=1'", true},
		{"missing", "", false}, {"silent", "exit 0", false},
		{"link", "echo 'WEBUI_GUARD=applied mode=allowlist entries=1 v6=1'", false},
		{"wrong-mode", "echo 'WEBUI_GUARD=applied mode=all entries=1 v6=1'", false},
		{"wrong-count", "echo 'WEBUI_GUARD=applied mode=allowlist entries=0 v6=1'", false},
		{"partial", "echo 'WEBUI_GUARD=partial mode=allowlist entries=1 v6=0';exit 8", false},
		{"stale", "echo '{\"mode\":\"local_only\",\"macs\":[]}' > \"$HNC_DIR/data/webui_access.json\"\necho 'WEBUI_GUARD=applied mode=allowlist entries=1 v6=1'", false},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			dir := t.TempDir()
			file := filepath.Join(dir, "bin", "webui_guard.sh")
			writeFileT(t, filepath.Join(dir, "data", "webui_access.json"), `{"mode":"allowlist","macs":["192.0.2.8"],"updated":133}`)
			switch tc.mode {
			case "missing":
			case "link":
				writeFileT(t, file+".real", tc.body+"\n")
				if err := os.Symlink(file+".real", file); err != nil {
					t.Fatal(err)
				}
			default:
				writeFileT(t, file, tc.body+"\n")
			}
			err := runBackupRestoreSyncScript(dir, "webui_guard.sh", time.Second, "apply")
			if (err == nil) != tc.success {
				t.Fatalf("guard confirmation %v", err)
			}
		})
	}
}

func TestBackup620SilentGuardWarnsAfterSave(t *testing.T) {
	dst := newFixture(t)
	writeFileT(t, filepath.Join(dst.dir, "bin", "webui_guard.sh"), "exit 0\n")
	result := policyBackupPost(t, newServer(dst.dir), transactionBundle(t))
	warnings, _ := result["warnings"].([]any)
	found := false
	for _, item := range warnings {
		if strings.Contains(asString(item), "webui_guard.sh") {
			found = true
		}
	}
	if result["ok"] != true || result["status"] != "partial" || !found {
		t.Fatalf("unverified firewall after successful import: %+v", result)
	}
}
