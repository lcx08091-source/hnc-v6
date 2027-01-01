package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 旧版两个处理器可以在 pending 已落盘后生成第三份有效温控设置。
// 模拟设备备注已替换、温控尚未恢复时中断，反复启动应得到一致结果。
func TestBackupOwnsOnlyRestoredFiles(t *testing.T) {
	for _, mode := range []string{"普通", "归档路径异常后重试", "回滚已开始"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			data := filepath.Join(root, "data")
			tx := filepath.Join(data, backupTxnDir)
			names := filepath.Join(data, "device_names.json")
			thermo := filepath.Join(data, "thermo_cruise.json")
			conflicts := filepath.Join(data, ".hnc-restore-conflicts")
			const before = `{"02:00:00:00:00:01":"原备注"}`
			const after = `{"02:00:00:00:00:01":"备份备注"}`
			writeFileT(t, names, before)
			writeFileT(t, thermo, restoreTestThermo(t, 22))
			_, err := stageBackupTransaction(data, map[string][]byte{"device_names.json": []byte(after), "thermo_cruise.json": []byte(restoreTestThermo(t, 57))})
			if err != nil {
				t.Fatal(err)
			}
			if err = os.Rename(filepath.Join(tx, "new.device_names.json"), names); err != nil {
				t.Fatal(err)
			}
			third := restoreTestThermo(t, 41)
			writeFileT(t, thermo, third)
			if mode == "归档路径异常后重试" {
				if err = os.Symlink(t.TempDir(), conflicts); err != nil {
					t.Fatal(err)
				}
				if recoverInterruptedBackup(root) == nil {
					t.Fatal("未能保存冲突原件前不应清除日志")
				}
				if filterRead(t, thermo) != third || filterRead(t, names) != after || checkConfigWriteTarget(root) == nil {
					t.Fatal("归档失败时损坏现场")
				}
				if err = os.Remove(conflicts); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "回滚已开始" {
				if err = os.Rename(filepath.Join(tx, "old.device_names.json"), names); err != nil {
					t.Fatal(err)
				}
			}
			for range 2 {
				if err := recoverInterruptedBackup(root); err != nil {
					t.Fatal(err)
				}
			}
			if filterRead(t, names) != before || filterRead(t, thermo) != third || checkConfigWriteTarget(root) != nil {
				t.Fatal("未保持第三方修改或没有撤回已替换项")
			}
			copies, err := os.ReadDir(conflicts)
			if err != nil || len(copies) != 1 {
				t.Fatalf("没有唯一归档 %v %v", copies, err)
			}
			saved := filepath.Join(conflicts, copies[0].Name())
			if st, err := os.Lstat(saved); err != nil || st.Mode().Perm() != 0600 || filterRead(t, saved) != third {
				t.Fatal("第三版配置未在私有目录中完整保留")
			}
			if _, err = os.Lstat(tx); !os.IsNotExist(err) {
				t.Errorf("待恢复日志未清除 %v", err)
			}
		})
	}
}

func TestBackupKeepsCoherentExternalAppLimitPair(t *testing.T) {
	s, _ := newRestoreTarget(t)
	data := filepath.Join(s.hncDir, "data")
	const before = `{"version":1,"items":[]}`
	const third = `{"version":1,"items":[{"mac":"02:00:00:00:09:18","app_id":"music","down_mbps":5}]}`
	const flat = "02:00:00:00:09:18 music 5\n"
	writeFileT(t, filepath.Join(data, "app_limits.json"), before)
	writeFileT(t, filepath.Join(data, "app_limits.flat"), "")
	_, err := stageBackupTransaction(data, map[string][]byte{"app_limits.json": []byte(before), "app_limits.flat": {}})
	if err != nil {
		t.Fatal(err)
	}
	writeFileT(t, filepath.Join(data, "app_limits.json"), third)
	writeFileT(t, filepath.Join(data, "app_limits.flat"), flat)
	for range 2 {
		if err := recoverInterruptedBackup(s.hncDir); err != nil {
			t.Fatal(err)
		}
	}
	if f, err := readRestoreAppLimits(s.hncDir); err != nil || len(f.Items) != 1 || f.Items[0].DownMbps != 5 {
		t.Fatalf("第三版应用限速未成对保留 %+v %v", f, err)
	}
}

func TestBackupRevertsSplitAppLimits(t *testing.T) {
	s, _ := newRestoreTarget(t)
	data := filepath.Join(s.hncDir, "data")
	source, flat := filepath.Join(data, "app_limits.json"), filepath.Join(data, "app_limits.flat")
	const before = `{"version":1,"items":[]}`
	const after = `{"version":1,"items":[{"mac":"02:00:00:00:09:18","app_id":"music","down_mbps":2}]}`
	const third = `{"version":1,"items":[{"mac":"02:00:00:00:09:18","app_id":"music","down_mbps":5}]}`
	writeFileT(t, source, before)
	writeFileT(t, flat, "")
	_, err := stageBackupTransaction(data, map[string][]byte{"app_limits.json": []byte(after), "app_limits.flat": []byte("02:00:00:00:09:18 music 2\n")})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(filepath.Join(data, backupTxnDir, "new.app_limits.flat"), flat); err != nil {
		t.Fatal(err)
	}
	writeFileT(t, source, third)
	for range 2 {
		if err := recoverInterruptedBackup(s.hncDir); err != nil {
			t.Fatal(err)
		}
	}
	if f, err := readRestoreAppLimits(s.hncDir); err != nil || len(f.Items) != 0 || filterRead(t, source) != before || filterRead(t, flat) != "" {
		t.Fatalf("源文件与脚本配置未成对恢复 %+v %v", f, err)
	}
	saved := filepath.Join(data, backupConflictDir, "app_limits.json."+backupDigest([]byte(third)))
	if filterRead(t, saved) != third {
		t.Error("第三版未完整归档")
	}
}

func TestBackupOnlineConflictThenExplicitRetry(t *testing.T) {
	s, mux := newRestoreTarget(t)
	e := seedRestoreThermo(t, s, 22)
	src := t.TempDir()
	writeFileT(t, filepath.Join(src, "data/thermo_cruise.json"), restoreTestThermo(t, 67))
	newImport := restoreJSON(t, policyBundle(t, src))
	data := filepath.Join(s.hncDir, "data")
	if _, err := stageBackupTransaction(data, map[string][]byte{"thermo_cruise.json": []byte(restoreTestThermo(t, 57))}); err != nil {
		t.Fatal(err)
	}
	third := restoreTestThermo(t, 41)
	writeFileT(t, e.configPath(), third)
	w := doV6JSONReq(t, mux, "POST", "/api/backup", newImport)
	t.Logf("首次导入 HTTP=%d %s", w.Code, w.Body.String())
	if w.Code < 400 || !strings.Contains(w.Body.String(), backupConflictDir) || !strings.Contains(w.Body.String(), "thermo_cruise.json") || checkConfigWriteTarget(s.hncDir) != nil {
		t.Fatal("冲突未告知或事务未完成")
	}
	checkRestoredThermo(t, s, mux, 41)
	w = doV6JSONReq(t, mux, "POST", "/api/backup", newImport)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	checkRestoredThermo(t, s, mux, 67)
	saved := filepath.Join(data, backupConflictDir, "thermo_cruise.json."+backupDigest([]byte(third)))
	if filterRead(t, saved) != third {
		t.Error("显式重试后丢失第三版")
	}
}

func TestBackupUndoOnStaleCommit(t *testing.T) {
	s, _ := newRestoreTarget(t)
	data := filepath.Join(s.hncDir, "data")
	const old = `{"02:00:00:00:09:18":"旧"}`
	names := filepath.Join(data, "device_names.json")
	writeFileT(t, names, old)
	thermo := filepath.Join(data, "thermo_cruise.json")
	writeFileT(t, thermo, restoreTestThermo(t, 22))
	items, err := stageBackupTransaction(data, map[string][]byte{
		"device_names.json":  []byte(`{"02:00:00:00:09:18":"新"}`),
		"thermo_cruise.json": []byte(restoreTestThermo(t, 57)),
	})
	if err != nil {
		t.Fatal(err)
	}
	third := restoreTestThermo(t, 41)
	writeFileT(t, thermo, third)
	rulesStore.mu.Lock()
	err = commitBackupLocked(data, items)
	rulesStore.mu.Unlock()
	if err == nil || !strings.Contains(err.Error(), backupConflictDir) || checkConfigWriteTarget(s.hncDir) != nil || filterRead(t, names) != old || filterRead(t, thermo) != third {
		t.Fatalf("提交时换代，未完好撤销并报告冲突 %v", err)
	}
}
