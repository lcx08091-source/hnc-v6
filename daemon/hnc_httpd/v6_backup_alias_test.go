package main

import (
	"encoding/json"
	"maps"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func expectAliasRestoreConflict(t *testing.T, s *server, bundle V6BackupBundle) {
	t.Helper()
	snapshot := func() map[string]string {
		files := mmSnapshot(t, s.hncDir)
		for _, path := range []string{rulesFilePath(s.hncDir), s.limitCtl.statePath(), macMergeArchivesPath(s.hncDir)} {
			files[path] = filterRead(t, path)
		}
		return files
	}
	before := snapshot()
	raw, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/backup", s.apiBackupPost)
	w := doV6JSONReq(t, mux, "POST", "/api/backup", string(raw))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "mac_aliases.json") || !strings.Contains(w.Body.String(), "冲突") {
		t.Errorf("want alias conflict, got HTTP %d %s", w.Code, w.Body)
	}
	if !maps.Equal(before, snapshot()) {
		t.Fatal("conflicting restore changed configuration, archive or usage")
	}
}

func TestBackupAliasClosedHandoff(t *testing.T) {
	dir, _ := identityServer(t, map[string]string{identityA: "Tablet"})
	mmWrite(t, dir, "bin/webui_guard.sh", "echo WEBUI_GUARD=applied mode=all entries=0 v6=1\n")
	at := time.Now()
	mmWrite(t, dir, "data/limit_ctl_state.json", ctlStateFile{Version: 1, Devices: map[string]*ctlDevState{
		identityA: {Usage: usageAcc{DayKey: at.Format(time.DateOnly), DayBytes: 123}},
	}})
	s := newServer(dir)
	t.Cleanup(s.dnsTK().Shutdown)
	mergeAt(t, s, identityA, identityB, at)
	bundle := policyBundle(t, dir)
	for range 2 {
		if res := policyBackupPost(t, s, bundle); res["status"] != "applied" {
			t.Fatal(res)
		}
		checkIdentityOwner(t, dir, identityB)
	}
	s = newServer(dir)
	t.Cleanup(s.dnsTK().Shutdown)
	if r := dispatchAction(s, "device_unmerge", map[string]string{"from_mac": identityA, "to_mac": identityB}, false); !r.OK {
		t.Fatal(r)
	}
	for range 2 {
		expectAliasRestoreConflict(t, s, bundle)
		s = newServer(dir)
		t.Cleanup(s.dnsTK().Shutdown)
		checkIdentityOwner(t, dir, identityA)
		if dev := s.limitCtl.st.Devices[identityA]; loadMACAliases(dir)[identityA] != "" || dev == nil || dev.Usage.DayBytes != 123 {
			t.Fatalf("split binding or usage changed after restart: %+v", s.limitCtl.st.Devices)
		}
	}
}

func TestBackupAliasActiveHandoff(t *testing.T) {
	for _, mode := range []string{"remove", "retarget", "drop_chain", "lost_redirect", "missing_archive", "different_transfer", "disk_changed", "archive_only", "unbound_archive"} {
		t.Run(mode, func(t *testing.T) {
			dir, s := identityServer(t, map[string]string{identityA: "Tablet"})
			mmWrite(t, dir, "bin/webui_guard.sh", "echo WEBUI_GUARD=applied mode=all entries=0 v6=1\n")
			t.Cleanup(s.dnsTK().Shutdown)
			at := time.Now()
			mergeAt(t, s, identityA, identityB, at)
			bundle := policyBundle(t, dir)
			switch mode {
			case "remove":
				bundle = filterBundle(t, map[string]string{"mac_aliases.json": `{}`})
			case "retarget":
				bundle = filterBundle(t, map[string]string{"mac_aliases.json": `{"` + identityA + `":"` + identityC + `"}`})
			case "drop_chain":
				mergeAt(t, s, identityB, identityC, at)
			case "lost_redirect":
				mergeAt(t, s, identityB, identityC, at)
				bundle = policyBundle(t, dir)
				archives := loadMacMergeArchives(dir)
				archives.Archives[1].RedirectedAliases = nil
				mmWrite(t, dir, macMergeArchivesRelPath, archives)
			case "missing_archive":
				mmWrite(t, dir, macMergeArchivesRelPath, `{"version":1,"archives":[]}`)
			case "different_transfer":
				archives := loadMacMergeArchives(dir)
				archives.Archives[0].MergedAt--
				mmWrite(t, dir, macMergeArchivesRelPath, archives)
			case "unbound_archive":
				archives := loadMacMergeArchives(dir)
				archives.Archives[0].MergedAt -= macMergeArchiveTTL + 1
				mmWrite(t, dir, macMergeArchivesRelPath, archives)
				mmWrite(t, dir, macAliasesRelPath, `{}`)
				mmWrite(t, dir, "data/limit_ctl_state.json", `{"version":1,"devices":{}}`)
				s = newServer(dir)
				t.Cleanup(s.dnsTK().Shutdown)
			case "archive_only":
				mmWrite(t, dir, "data/limit_ctl_state.json", `{"version":1,"devices":{}}`)
				s = newServer(dir)
				t.Cleanup(s.dnsTK().Shutdown)
				bundle = filterBundle(t, map[string]string{"mac_aliases.json": `{}`})
			case "disk_changed":
				mmWrite(t, dir, "data/limit_ctl_state.json", `{"version":1,"devices":{}}`)
			}
			expectAliasRestoreConflict(t, s, bundle)
		})
	}
}

func TestBackupAliasOlderMergeOfSameDevices(t *testing.T) {
	dir, s := identityServer(t, map[string]string{identityA: "Tablet"})
	t.Cleanup(s.dnsTK().Shutdown)
	mmWrite(t, dir, "bin/webui_guard.sh", "echo WEBUI_GUARD=applied mode=all entries=0 v6=1\n")
	now := time.Now()
	mergeAt(t, s, identityA, identityB, now.Add(-89*24*time.Hour))
	previous := policyBundle(t, dir)
	pair := map[string]string{"from_mac": identityA, "to_mac": identityB}
	if r := dispatchAction(s, "device_unmerge", pair, false); !r.OK {
		t.Fatal(r)
	}
	pair["force"] = "true"
	if r := dispatchAction(s, "device_merge", pair, false); !r.OK {
		t.Fatal(r)
	}
	expectAliasRestoreConflict(t, s, previous)
	policyBackupPost(t, s, policyBundle(t, dir))
	pruneMACAliases(dir, now.Add(2*24*time.Hour).Unix())
	s = newServer(dir)
	t.Cleanup(s.dnsTK().Shutdown)
	delete(pair, "force")
	if r := dispatchAction(s, "device_unmerge", pair, false); !r.OK {
		t.Fatal(r)
	}
	checkIdentityOwner(t, dir, identityA)
}

func TestBackupAliasProtectedDevices(t *testing.T) {
	for _, mac := range []string{mmSim, "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"} {
		for _, pair := range [][2]string{{identityA, mac}, {mac, identityB}} {
			t.Run(pair[0]+"_to_"+pair[1], func(t *testing.T) {
				src := t.TempDir()
				mmWrite(t, src, macAliasesRelPath, map[string]string{pair[0]: pair[1]})
				s, mux := newRestoreTarget(t)
				const name = "mac_aliases.json"
				mmWrite(t, s.hncDir, macAliasesRelPath, `{}`)
				bundle := restoreInput(t, src, name, name)
				w := doV6JSONReq(t, mux, "POST", "/api/backup", restoreJSON(t, bundle))
				if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), name) || filterRead(t, macAliasesPath(s.hncDir)) != "{}" {
					t.Errorf("accepted protected alias %v: HTTP %d %s", pair, w.Code, w.Body)
				}
			})
		}
	}
}

func TestBackupAliasChainAndLegacy(t *testing.T) {
	dir, s := identityServer(t, map[string]string{identityA: "Tablet"})
	mmWrite(t, dir, "bin/webui_guard.sh", "echo WEBUI_GUARD=applied mode=all entries=0 v6=1\n")
	t.Cleanup(s.dnsTK().Shutdown)
	legacy := filterBundle(t, map[string]string{"mac_aliases.json": `{"` + identityD + `":"` + identityA + `"}`})
	legacy.SchemaVersion = "6.1"
	policyBackupPost(t, s, legacy)
	if r := dispatchAction(newServer(dir), "device_unmerge", map[string]string{"from_mac": identityD, "to_mac": identityA}, false); !r.OK {
		t.Fatal(r)
	}
	at := time.Now()
	mergeAt(t, s, identityA, identityB, at)
	mergeAt(t, s, identityB, identityC, at)
	bundle := policyBundle(t, dir)
	policyBackupPost(t, s, bundle)
	for _, pair := range [][2]string{{identityB, identityC}, {identityA, identityB}} {
		s = newServer(dir)
		if loadMACAliases(dir)[pair[0]] != pair[1] {
			t.Fatalf("lost alias %v", pair)
		}
		if r := dispatchAction(s, "device_unmerge", map[string]string{"from_mac": pair[0], "to_mac": pair[1]}, false); !r.OK {
			t.Fatal(r)
		}
	}
	if aliases := loadMACAliases(dir); len(aliases) != 0 {
		t.Fatal(aliases)
	}
	checkIdentityOwner(t, dir, identityA)
}

func TestBackupAliasNewHost(t *testing.T) {
	src := t.TempDir()
	mmWrite(t, src, macAliasesRelPath, map[string]string{identityA: identityB})
	bundle := policyBundle(t, src)
	s, mux := newRestoreTarget(t)
	old := v6BackupSysNetRoot
	v6BackupSysNetRoot = filepath.Join(t.TempDir(), "sys")
	t.Cleanup(func() { v6BackupSysNetRoot = old })
	writeFileT(t, filepath.Join(v6BackupSysNetRoot, "ap0", "address"), identityB+"\n")
	mmWrite(t, s.hncDir, "run/hnc_state", "ACTIVE:ap0")
	mmWrite(t, s.hncDir, macAliasesRelPath, `{}`)
	w := doV6JSONReq(t, mux, "POST", "/api/backup", restoreJSON(t, bundle))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "mac_aliases.json") || filterRead(t, macAliasesPath(s.hncDir)) != "{}" {
		t.Errorf("accepted host alias HTTP %d %s", w.Code, w.Body)
	}
}
