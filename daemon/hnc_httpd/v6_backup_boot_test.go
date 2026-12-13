package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// 使用测试二进制中的真实 main 和同一把单实例锁。只进入 -recover-backup，
// 不开监听、不启动后台调度，也不改变宿主网络。
func TestBackupRecoveryOnlyEntry(t *testing.T) {
	if root := os.Getenv("HNC_TEST_RECOVERY_ROOT"); root != "" {
		os.Args = []string{"hnc_httpd", "-hnc-dir", root, "-recover-backup"}
		main()
		return
	}
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	run := filepath.Join(dir, "run")
	if err := os.MkdirAll(run, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(data, "rules.json")
	old := `{"old":true}`
	writeFileT(t, path, old)
	items, err := stageBackupTransaction(data, map[string][]byte{"rules.json": []byte(`{"changed":true}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(data, backupTxnDir, "new."+items[0].Name), path); err != nil {
		t.Fatal(err)
	}
	invoke := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestBackupRecoveryOnlyEntry$")
		cmd.Env = append(os.Environ(), "HNC_TEST_RECOVERY_ROOT="+dir)
		out, err := cmd.CombinedOutput()
		t.Logf("recovery child result %v %s", err, out)
		if ctx.Err() != nil {
			t.Fatal(ctx.Err())
		}
		return err
	}
	lock, err := os.OpenFile(filepath.Join(run, "httpd.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	if invoke() == nil {
		t.Fatal("单实例锁已占用，恢复不能成功")
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != `{"changed":true}` {
		t.Fatal("与原服务并发改写了配置")
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if err := invoke(); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != old {
		t.Fatal("重启恢复失败")
	}
	for _, name := range []string{"httpd.pid", "local_admin.secret"} {
		if _, err := os.Stat(filepath.Join(run, name)); !os.IsNotExist(err) {
			t.Fatalf("仅恢复模式启动了服务 %s", name)
		}
	}
}
