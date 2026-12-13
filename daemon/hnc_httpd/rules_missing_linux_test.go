package main

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestMissingRulesCleanInstallAndObservedLoss(t *testing.T) {
	dir := t.TempDir()
	path := rulesFilePath(dir)
	s := newServer(dir)
	if got := configHTTP(t, s.apiConfig, "/api/config", 200); got["auth_required"] != true || got["remote_enabled"] != false {
		t.Fatal("首装默认不应开放远程或匿名访问")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("只读请求建立了首装配置", err)
	}
	writeFileT(t, path, `{"auth_required":false,"remote_enabled":true,"devices":{}}`)
	configHTTP(t, s.apiConfig, "/api/config", 200)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	configHTTP(t, s.apiConfig, "/api/config", 503)
	if !readAuthRequired(dir) {
		t.Fatal("缺文件时不能沿用关闭鉴权的旧配置")
	}
	if err := rulesStore.SetTop(dir, "hotspot_ssid", "wrong"); err == nil {
		t.Fatal("将已知缺失文件误作首次安装")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("无备份时写入了空规则", err)
	}
}

func TestMissingRulesReadOnlyThenControlledRecovery(t *testing.T) {
	dir := t.TempDir()
	path := rulesFilePath(dir)
	backup := filepath.Join(dir, "data", ".json_backups")
	writeFileT(t, filepath.Join(backup, "rules.json.1.bak"), `{"devices":{"aa:bb:cc:dd:ee:01":{"mark_id":5,"down_mbps":8,"limit_pending_sync":true}},"blacklist":["aa:bb:cc:dd:ee:01"],"future":9007199254740993}`)
	writeFileT(t, filepath.Join(backup, "rules.json.2.bak"), `{"auth_required":"wrong"}`)
	writeFileT(t, filepath.Join(backup, "rules.json.3.bad.bak"), `{"devices":{}}`)
	s := newServer(dir)
	configHTTP(t, s.apiConfig, "/api/config", 503)
	rs := &rulesStoreEngine{}
	if _, err := rs.ReadAll(dir); err == nil {
		t.Fatal("缺失文件被当作空快照公开")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("查询不应恢复规则", err)
	}
	if err := rs.SetTop(dir, "hotspot_ssid", "saved"); err != nil {
		t.Fatal(err)
	}
	obs, _, ok := readPolicyRules(dir)
	if !ok || !obs[tMAC].Rule.Blocked || obs[tMAC].Rule.DownKbit != 8000 {
		t.Fatal("受控保存丢失封锁或旧规则", obs)
	}
	if b, err := os.ReadFile(path); err != nil || !bytes.Contains(b, []byte(`"future":9007199254740993`)) || !bytes.Contains(b, []byte(`"limit_pending_sync":true`)) {
		t.Fatal("恢复时丢失历史字段", string(b), err)
	}
	if got := configHTTP(t, s.apiConfig, "/api/config", 200); got["hotspot_ssid"] != "saved" {
		t.Fatal("恢复后控制面的可见值不一致")
	}
	matches, err := filepath.Glob(path + ".corrupt.*")
	if err != nil || len(matches) != 0 {
		t.Fatal("原文件不存在时不应生成损坏原件", matches, err)
	}
}

func TestMissingRulesRejectUncertainSource(t *testing.T) {
	for _, kind := range []string{"bad", "flagged", "link", "fifo", "directory_link", "transaction"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			data := filepath.Join(dir, "data")
			backup := filepath.Join(data, ".json_backups")
			bak := filepath.Join(backup, "rules.json.1.bak")
			if err := os.MkdirAll(backup, 0700); err != nil {
				t.Fatal(err)
			}
			var err error
			switch kind {
			case "bad":
				writeFileT(t, bak, `{"devices":42}`)
			case "flagged":
				writeFileT(t, bak+".bad.bak", `{}`)
			case "link":
				writeFileT(t, bak+".other", `{}`)
				err = os.Symlink(bak+".other", bak)
			case "fifo":
				err = syscall.Mkfifo(bak, 0600)
			case "directory_link":
				if err = os.Remove(backup); err == nil {
					err = os.Symlink(t.TempDir(), backup)
				}
			case "transaction":
				writeFileT(t, filepath.Join(data, backupTxnDir, backupTxnMarker), "1")
				writeFileT(t, bak, `{}`)
			}
			if err != nil {
				t.Fatal(err)
			}
			configHTTP(t, newServer(dir).apiConfig, "/api/config", 503)
			if err := (&rulesStoreEngine{}).SetTop(dir, "hotspot_ssid", "wrong"); err == nil {
				t.Fatal("来源不确定时仍写入了新规则")
			}
			if _, err := os.Lstat(rulesFilePath(dir)); !os.IsNotExist(err) {
				t.Fatal("恢复失败时创建了空文件", err)
			}
		})
	}
}
