//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBackupStatus620FIFO(t *testing.T) {
	dir := t.TempDir()
	old := v6BackupSysNetRoot
	v6BackupSysNetRoot = filepath.Join(dir, "sys")
	t.Cleanup(func() { v6BackupSysNetRoot = old })
	requireReadonlyFIFO620(t, filepath.Join(dir, "run", "hnc_state"), func() { _ = isBackupProtectedHostMAC(dir, "02:11:22:33:44:55") })
}

func TestBackupStatus620RestoreHostGuard(t *testing.T) {
	dir := t.TempDir()
	old := v6BackupSysNetRoot
	v6BackupSysNetRoot = filepath.Join(dir, "sys")
	t.Cleanup(func() { v6BackupSysNetRoot = old })
	addr := filepath.Join(v6BackupSysNetRoot, "wlan2", "address")
	state := filepath.Join(dir, "run", "hnc_state")
	host := "02:11:22:33:44:55"
	writeFileT(t, addr, host+"\n")
	blocked := map[string][]byte{"rules.json": []byte(`{"devices":{},"blacklist":["02:11:22:33:44:55"]}`)}
	original := `{"devices":{},"billing_day":17}`
	path := filepath.Join(dir, "data", "rules.json")
	restore := func(doc map[string][]byte, want string) {
		t.Helper()
		writeFileT(t, path, original)
		_, err := restoreBackupFiles(dir, doc, false)
		if want != "" {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("应拒绝不安全恢复 %s, 得到 %v", want, err)
			}
			if b, rerr := os.ReadFile(path); rerr != nil || string(b) != original {
				t.Error("拒绝恢复后已覆盖旧配置")
			}
		} else if err != nil {
			t.Errorf("安全恢复误拒绝 %v", err)
		}
	}
	restore(blocked, "")
	writeFileT(t, state, "PENDING")
	restore(blocked, "")
	writeFileT(t, state, "ACTIVE:wlan2")
	if !isBackupProtectedHostMAC(dir, host) {
		t.Fatal("未识别宿主机自身")
	}
	restore(blocked, "protected")
	other := map[string][]byte{"rules.json": []byte(`{"devices":{},"blacklist":["02:11:22:33:44:66"]}`)}
	restore(other, "")
	det := filepath.Join(dir, "run", "iface_detect.json")
	writeFileT(t, det, `{"iface":"ap0","authoritative":true}`)
	restore(other, "conflicting")
	writeFileT(t, det, `{"iface":"wlan2","authoritative":true}`)
	restore(other, "")
	writeFileT(t, state, "ACTIVE:../bad")
	if _, err := ExportBackupBundle(dir); err != nil {
		t.Errorf("读取备份受损坏状态影响: %v", err)
	}
	restore(blocked, "hotspot")
	restore(map[string][]byte{"rules.json": []byte(`{"devices":{"02:11:22:33:44:55":{"limit_enabled":false}}}`)}, "")
	writeFileT(t, state, "ACTIVE:wlan2")
	if err := os.Rename(addr, addr+".old"); err != nil {
		t.Fatal(err)
	}
	restore(other, "")
	if err := os.Symlink(addr+".old", addr); err != nil {
		t.Fatal(err)
	}
	restore(other, "hotspot")
	if err := os.Remove(addr); err != nil {
		t.Fatal(err)
	}
	requireReadonlyFIFO620(t, addr, func() { _ = isBackupProtectedHostMAC(dir, host) })
}

func TestBackupStatus620OnlyActive(t *testing.T) {
	dir := t.TempDir()
	old := v6BackupSysNetRoot
	v6BackupSysNetRoot = filepath.Join(dir, "sys")
	t.Cleanup(func() { v6BackupSysNetRoot = old })
	writeFileT(t, filepath.Join(dir, "run", "hnc_state"), "ACTIVE:../bad")
	for _, c := range []struct {
		name, body string
		active     bool
	}{
		{"rules.json", `{"devices":{"02:11:22:33:44:55":{"limit_enabled":true,"down_mbps":2}}}`, true},
		{"rules.json", `{"devices":{"02:11:22:33:44:55":{"mark_id":91,"down_mbps":2}}}`, true},
		{"rules.json", `{"devices":{"02:11:22:33:44:55":{"limit_enabled":false,"mark_id":91,"down_mbps":2}}}`, false},
		{"rules.json", `{"devices":{"02:11:22:33:44:55":{"delay_ms":100}}}`, true},
		{"rules.json", `{"devices":{"02:11:22:33:44:55":{"sqm_enabled":true}}}`, true},
		{"rules.json", `{"devices":{"02:11:22:33:44:55":{"app_qos":true}}}`, true},
		{"rules.json", `{"devices":{},"blacklist":[]}`, false},
		{"app_limits.json", `{"items":[{"mac":"02:11:22:33:44:55","app_id":"video","down_mbps":1}]}`, true},
		{"app_limits.json", `{"items":[{"mac":"02:11:22:33:44:55","app_id":"video","down_mbps":0}]}`, false},
		{"limit_policies.json", `{"devices":{"02:11:22:33:44:55":{"quota":{"action":"block","daily_gb":1}}}}`, true},
		{"limit_policies.json", `{"devices":{"02:11:22:33:44:55":{}}}`, false},
	} {
		err := checkRestoreHostEvidence(dir, map[string][]byte{c.name: []byte(c.body)})
		if (err != nil) != c.active || err != nil && !strings.Contains(err.Error(), "hotspot") {
			t.Errorf("%s %s, active=%v, err=%v", c.name, c.body, c.active, err)
		}
	}
}
