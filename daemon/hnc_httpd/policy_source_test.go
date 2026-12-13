package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPolicyReadRejectsLinkedConfig(t *testing.T) {
	for _, name := range []string{billingPhone, billingRules} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			path := filepath.Join(f.dir, "data", name)
			writeFileT(t, path, `{"billing_day":15}`)
			if day := f.c.readBillingDay(); day != 15 {
				t.Fatalf("测试配置不可用 %d", day)
			}
			// 目标仍是相同文件和相同时间戳；缓存不能绕过路径检查。
			if err := os.Rename(path, path+".old"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(path+".old", path); err != nil {
				t.Fatal(err)
			}
			if day := f.c.readBillingDay(); day != 0 {
				t.Errorf("缓存继续使用链接配置 %d", day)
			}
			if day := readBillingSnapshot(f.dir, nil, "").day; day != 0 {
				t.Errorf("直接读取使用了链接配置 %d", day)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(path+".old", path); err != nil {
				t.Fatal(err)
			}
			if day := f.c.readBillingDay(); day != 15 {
				t.Fatalf("恢复普通文件后未解除保护 %d", day)
			}
		})
	}
}

func TestPolicyStateRejectsLinksAndResumes(t *testing.T) {
	for _, name := range []string{"limit_policies.json", backupLocalCtlState} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			path := filepath.Join(f.dir, "data", name)
			writeFileT(t, path+".old", `{"version":1,"devices":{}}`)
			if err := os.Symlink(path+".old", path); err != nil {
				t.Fatal(err)
			}
			f.newCtl()
			set := func() actionResp {
				return f.c.actionQuotaSet(map[string]string{"mac": tMAC, "monthly_gb": "1", "action": "block"})
			}
			if r := set(); r.OK {
				t.Fatal("链接配置不应被当成可读写的正式配置")
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(path+".old", path); err != nil {
				t.Fatal(err)
			}
			f.c.tick(at(28, 21, 52))
			if r := set(); !r.OK {
				t.Fatal("恢复普通文件后仍无法设置配额", r)
			}
		})
	}
}

func TestPolicyWritesDeferUntilRecovery(t *testing.T) {
	f := newFixture(t)
	files := map[string][]byte{
		"limit_policies.json": []byte(`{"version":1,"devices":{}}`),
		backupLocalCtlState:   []byte(`{"version":1,"devices":{}}`),
	}
	if _, err := stageBackupTransaction(filepath.Join(f.dir, "data"), files); err != nil {
		t.Fatal(err)
	}
	if r := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "daily_gb": "1", "action": "block"}); r.OK {
		t.Fatal("导入未完成时误写新规则")
	}
	f.c.mu.Lock()
	err := f.c.saveStateLocked(at(28, 21, 52), true)
	f.c.mu.Unlock()
	if err == nil {
		t.Fatal("导入未完成时误写计费状态")
	}
	if err := recoverInterruptedBackup(f.dir); err != nil {
		t.Fatal(err)
	}
	if r := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "daily_gb": "1", "action": "block"}); !r.OK {
		t.Fatal("恢复后策略保存仍不可用", r)
	}
}
