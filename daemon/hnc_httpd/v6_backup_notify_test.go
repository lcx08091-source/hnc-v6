package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBackupWatchdogFailureAfterCommit(t *testing.T) {
	b := transactionBundle(t)
	for _, mode := range []string{"api", "direct"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			if err := os.Mkdir(filepath.Join(f.dir, "run", "app_limit.dirty"), 0700); err != nil {
				t.Fatal(err)
			}
			if mode == "api" {
				out := policyBackupPost(t, newServer(f.dir), b)
				if out["ok"] != true || out["status"] != actionStatusPartial || out["restored_count"] != float64(len(b.Files)) || !strings.Contains(fmt.Sprint(out["warnings"]), "看门狗") {
					t.Fatalf("未显示看门狗同步失败或丢失已恢复文件 %+v", out)
				}
			} else {
				files, err := RestoreBackupBundle(f.dir, b)
				if err == nil || !strings.Contains(err.Error(), "看门狗") || len(files) != len(b.Files) {
					t.Fatalf("未区别未提交与提交后通知失败 %v %v", files, err)
				}
			}
			raw, err := os.ReadFile(filepath.Join(f.dir, "data", "app_limits.flat"))
			if err != nil || !strings.Contains(string(raw), "video") {
				t.Fatalf("配置未提交 %s %v", raw, err)
			}
			if _, err := os.Stat(filepath.Join(f.dir, "data", backupTxnDir)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("意外留下未提交事务 %v", err)
			}
		})
	}
}
