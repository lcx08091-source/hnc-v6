package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func filterBundle(t *testing.T, files map[string]string) V6BackupBundle {
	t.Helper()
	b := V6BackupBundle{SchemaVersion: v6BackupSchemaVersion, Files: map[string]json.RawMessage{}, FileCount: len(files)}
	contents := map[string][]byte{}
	for k, v := range files {
		raw, err := canonicalCompactJSON([]byte(v))
		if err != nil {
			t.Fatal(err)
		}
		contents[k] = raw
		b.Files[k] = raw
	}
	b.SHA256, b.FileSHA256 = computeBackupManifestSHA256(contents)
	return b
}

func TestFilterRestoreRemovesOldAndKeepsFailureEvidence(t *testing.T) {
	s, _, dir := newV6TestMux(t)
	t.Cleanup(s.dnsTK().Shutdown)
	filterStubConn(t, dir)
	writeStub(t, dir, "webui_guard.sh", "echo WEBUI_GUARD=applied mode=all entries=0 v6=1\n")
	filterWrite(t, rulesFilePath(dir), `{"devices":{"aa:bb:cc:00:00:07":{"whitelist":true}},"quic_block":true,"whitelist_mode":true}`)
	filterWrite(t, connBlocksFlat(dir), filterMAC+" 198.51.100.11\n")
	filterWrite(t, connBlocksDNS(dir), filterMAC+" test-old.example\n")
	writeStub(t, dir, "quic_block_sync.sh", `echo quic >> "$HNC_DIR/run/filter-log"; echo QUIC_BLOCK=off`)
	writeStub(t, dir, "whitelist_sync.sh", `echo whitelist >> "$HNC_DIR/run/filter-log"; echo WHITELIST=off`)
	writeStub(t, dir, "encdns_sync.sh", `echo encdns >> "$HNC_DIR/run/filter-log"; echo ENCDNS=unverified;exit 14`)
	bundle := filterBundle(t, map[string]string{"rules.json": `{"devices":{}}`, "app_controls.json": `{"time_limits":[],"category_blocks":[]}`, "encdns.json": `{"policy":"off","devices":{}}`})
	result := policyBackupPost(t, s, bundle)
	if result["ok"] != true || result["status"] != "partial" || result["restored_count"] != float64(3) || !strings.Contains(fmt.Sprint(result["warnings"]), "加密 DNS") {
		t.Fatalf("lost committed files or warning %+v", result)
	}
	if data := filterRead(t, filepath.Join(dir, "run", "filter-log")); data != "whitelist\nquic\nencdns\n" {
		t.Fatalf("did not replay all controls once: %q", data)
	}
	for _, file := range []string{connBlocksFlat(dir), connBlocksDNS(dir), filepath.Join(dir, "run", "synced")} {
		if data := filterRead(t, file); data != "" {
			t.Fatalf("retained deleted blocks in %s: %s", file, data)
		}
	}
	if old := lastFilterSync(dir, encSyncFile); old.State != "failed" {
		t.Fatal(old)
	}
	writeStub(t, dir, "encdns_sync.sh", "echo ENCDNS=off\n")
	s.connBlockRefresh()
	if old := lastFilterSync(dir, encSyncFile); old.State != "verified" {
		t.Fatal(old)
	}
}

func TestFilterRestoreRejectsInvalidInputWithoutReplacingUserRules(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "data"), 0700); err != nil {
		t.Fatal(err)
	}
	old := `{"devices":{},"quic_block":true}`
	filterWrite(t, rulesFilePath(dir), old)
	for name, bad := range map[string]string{
		"app_controls.json": `{"time_limits":[{"mac":"aa:bb:cc:00:00:07","app_id":"video","minutes":-20}]}`,
		"conn_blocks.json":  `{"items":[{"mac":"aa:bb:cc:00:00:07","kind":"domain","value":"bad\nwrong"}]}`,
		"encdns.json":       `{"policy":"strict","devices":{"bad":"dot"}}`,
		"rules.json":        `{"whitelist_mode":true,"devices":{"aa:bb:cc:00:00:07":{"whitelist":"true"}}}`,
	} {
		files := map[string]string{"rules.json": `{"devices":{}}`}
		files[name] = bad
		if _, err := RestoreBackupBundle(dir, filterBundle(t, files)); err == nil || filterRead(t, rulesFilePath(dir)) != old {
			t.Errorf("accepted damaged %s: %v", name, err)
		}
	}
}

func TestFilterRestoreClearsOldBooleanFormats(t *testing.T) {
	dir, s := filterEnv(t)
	filterWrite(t, rulesFilePath(dir), `{"devices":{},"quic_block":1,"whitelist_mode":"on"}`)
	writeStub(t, dir, "quic_block_sync.sh", `echo quic >> "$HNC_DIR/run/cleanup";echo QUIC_BLOCK=off`)
	writeStub(t, dir, "whitelist_sync.sh", `echo whitelist >> "$HNC_DIR/run/cleanup";echo WHITELIST=off`)
	const next = `{"devices":{}}`
	plan := planFilterRestore(dir, map[string][]byte{"rules.json": []byte(next)})
	filterWrite(t, rulesFilePath(dir), next)
	if err := plan.apply(s); err != nil {
		t.Fatal(err)
	}
	if got := filterRead(t, filepath.Join(dir, "run", "cleanup")); got != "whitelist\nquic\n" {
		t.Fatal("old filter cleanup mismatch", got)
	}
}
