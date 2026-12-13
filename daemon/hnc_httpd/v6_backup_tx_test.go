package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func transactionBundle(t *testing.T) V6BackupBundle {
	t.Helper()
	src := newFixture(t)
	writeFileT(t, filepath.Join(src.dir, "data", "device_names.json"), `{"aa:bb:cc:dd:ee:01":"新设备"}`)
	writeFileT(t, filepath.Join(src.dir, "data", "app_limits.json"), `{"version":1,"items":[{"mac":"aa:bb:cc:dd:ee:01","app_id":"video","down_mbps":1.5}]}`)
	return policyBundle(t, src.dir)
}

func TestBackupTransactionFailureLeavesAllOriginals(t *testing.T) {
	b := transactionBundle(t)
	for _, which := range []string{"rules.json", "app_limits.flat", "device_names.json"} {
		t.Run(which, func(t *testing.T) {
			dst := t.TempDir()
			dir := filepath.Join(dst, "data")
			writeFileT(t, filepath.Join(dir, "app_limits.json"), `{"version":1,"items":[]}`)
			original := filepath.Join(dir, "app_limits.json")
			if err := os.Chmod(original, 0640); err != nil {
				t.Fatal(err)
			}
			guard := filepath.Join(dst, "outside")
			writeFileT(t, guard, "keep")
			if which == "device_names.json" {
				if err := os.Symlink(guard, filepath.Join(dir, which)); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Mkdir(filepath.Join(dir, which), 0700); err != nil {
				t.Fatal(err)
			}
			if _, err := RestoreBackupBundle(dst, b); err == nil {
				t.Errorf("故障未报告 %s", which)
			}
			old, err := os.ReadFile(original)
			if err != nil || string(old) != `{"version":1,"items":[]}` {
				t.Errorf("受损前置文件 %s %v", old, err)
			}
			if st, err := os.Stat(original); err != nil || st.Mode().Perm() != 0640 {
				t.Errorf("原文件权限改变 %v %v", st, err)
			}
			if data, err := os.ReadFile(guard); err != nil || string(data) != "keep" {
				t.Fatalf("无关文件被改动 %q %v", data, err)
			}
		})
	}
}

func TestBackupRejectsMalformedOrLinkedSource(t *testing.T) {
	for _, mode := range []string{"malformed", "linked", "oversized"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			name := filepath.Join(dir, "data", "rules.json")
			switch mode {
			case "malformed":
				writeFileT(t, name, "{")
			case "oversized":
				writeFileT(t, name, `{"a":"`+strings.Repeat("x", v6BackupMaxSingleFile)+`"}`)
			case "linked":
				guard := filepath.Join(dir, "outside")
				writeFileT(t, guard, `{"marker":"do-not-export"}`)
				if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(guard, name); err != nil {
					t.Fatal(err)
				}
			}
			if b, err := ExportBackupBundle(dir); err == nil {
				t.Fatalf("损坏或链接的配置不应导出成功 %d", b.FileCount)
			}
		})
	}
}

func TestBackupRejectsTrailingDataAndMismatchedCount(t *testing.T) {
	for _, mode := range []string{"trailing", "count"} {
		t.Run(mode, func(t *testing.T) {
			b := transactionBundle(t)
			if mode == "count" {
				b.FileCount++
			}
			raw, err := json.Marshal(b)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "trailing" {
				raw = append(raw, '{', '}')
			}
			dst := newFixture(t)
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/api/backup", bytes.NewReader(raw))
			r.RemoteAddr = "127.0.0.1:1234"
			newServer(dst.dir).apiBackupPost(w, r)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("错误备份应拒绝，实际 %d %s", w.Code, w.Body.String())
			}
			if _, err := os.Stat(filepath.Join(dst.dir, "data", "app_limits.json")); !os.IsNotExist(err) {
				t.Fatal("拒绝时落盘了")
			}
		})
	}
}

// 临时目录真实 rename / fsync，在不同提交点保留事务目录，模拟进程被杀后
// 的文件状态。该测试不模拟存储芯片断电、内核页缓存丢失或 Android 文件系统。
func TestBackupInterruptedTransactionIsRecoverable(t *testing.T) {
	for _, mode := range []string{"interrupted", "retry_undo", "failed_commit", "complete", "outside_changed"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			data := filepath.Join(root, "data")
			dir := filepath.Join(data, backupTxnDir)
			old := filepath.Join(data, "device_names.json")
			writeFileT(t, old, `{"old":true}`)
			if err := os.Chmod(old, 0640); err != nil {
				t.Fatal(err)
			}
			files := map[string][]byte{"app_limits.flat": []byte("changed"), "device_names.json": []byte(`{"old":false}`), "rules.json": []byte("{}")}
			items, err := stageBackupTransaction(data, files)
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "failed_commit":
				// 第三个目标在前两个 rename 后故障，必须自动回滚所有目标。
				if err := os.Remove(filepath.Join(dir, "new.rules.json")); err != nil {
					t.Fatal(err)
				}
				rulesStore.mu.Lock()
				err := commitBackupLocked(data, items)
				rulesStore.mu.Unlock()
				if err == nil {
					t.Fatal("提交应失败")
				}
			case "complete":
				rulesStore.mu.Lock()
				err := commitBackupLocked(data, items)
				rulesStore.mu.Unlock()
				if err != nil {
					t.Fatal(err)
				}
			default:
				for _, item := range items[:2] {
					if err := os.Rename(filepath.Join(dir, "new."+item.Name), filepath.Join(data, item.Name)); err != nil {
						t.Fatal(err)
					}
				}
				if mode == "retry_undo" {
					if err := os.Rename(filepath.Join(dir, "old.device_names.json"), old); err != nil {
						t.Fatal(err)
					}
				}
				if mode == "outside_changed" {
					writeFileT(t, old, "outside")
					if err := recoverInterruptedBackup(root); err == nil {
						t.Fatal("不能丢弃外部修改")
					}
					if b, err := os.ReadFile(old); err != nil || string(b) != "outside" {
						t.Fatalf("改坏外部值 %q %v", b, err)
					}
					return
				}
			}
			for i := 0; i < 2; i++ {
				if err := recoverInterruptedBackup(root); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Fatalf("残留日志 %v", err)
			}
			if mode == "complete" {
				for name, want := range files {
					got, err := os.ReadFile(filepath.Join(data, name))
					if err != nil || !bytes.Equal(got, want) {
						t.Fatalf("提交内容错 %s %q %v", name, got, err)
					}
				}
				return
			}
			if got, err := os.ReadFile(old); err != nil || string(got) != `{"old":true}` {
				t.Fatalf("旧文件未恢复 %q %v", got, err)
			}
			if st, err := os.Stat(old); err != nil || st.Mode().Perm() != 0640 {
				t.Fatalf("旧权限未恢复 %v %v", st, err)
			}
			for _, name := range []string{"rules.json", "app_limits.flat"} {
				if _, err := os.Stat(filepath.Join(data, name)); !os.IsNotExist(err) {
					t.Fatalf("新文件残留 %s", name)
				}
			}
		})
	}
}

func TestBackupRecoveryRefusesNonOwnedEntries(t *testing.T) {
	for _, mode := range []string{"data_link", "journal_link", "linked_file", "unowned", "unknown_target", "out_of_tree"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			other := t.TempDir()
			guard := filepath.Join(other, "keep")
			writeFileT(t, guard, "keep")
			data := filepath.Join(root, "data")
			dir := filepath.Join(data, backupTxnDir)
			if mode == "data_link" {
				if err := os.Symlink(other, data); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "journal_link" {
				if err := os.MkdirAll(data, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(other, dir); err != nil {
					t.Fatal(err)
				}
			} else if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "linked_file":
				if err := os.Symlink(guard, filepath.Join(dir, "old.rules.json")); err != nil {
					t.Fatal(err)
				}
			case "unowned":
				writeFileT(t, filepath.Join(dir, "not-owned"), "keep")
			case "unknown_target", "out_of_tree":
				name := "remote_tokens.json"
				if mode == "out_of_tree" {
					name = "../keep"
				}
				if err := writeJSONAtomic(filepath.Join(dir, backupTxnMarker), []backupTxnItem{{Name: name, After: backupDigest([]byte("keep"))}}); err != nil {
					t.Fatal(err)
				}
			}
			if err := recoverInterruptedBackup(root); err == nil {
				t.Fatal("应拒绝恢复")
			}
			if got, err := os.ReadFile(guard); err != nil || string(got) != "keep" {
				t.Fatalf("无关文件受损 %q %v", got, err)
			}
		})
	}
}
