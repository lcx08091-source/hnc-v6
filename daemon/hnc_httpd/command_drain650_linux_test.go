//go:build linux || android

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 用真实子进程检查停止顺序。真实队列和同步锁另在 netns 的 drain 组中核对。
func beginSync650(t *testing.T, body string) string {
	t.Helper()
	dir := controlScript620(t, body)
	if err := os.Rename(filepath.Join(dir, "bin", "probe.sh"), filepath.Join(dir, "bin", "v6_sync.sh")); err != nil {
		t.Fatal(err)
	}
	prev := httpCommands
	httpCommands = newCommandSet()
	t.Cleanup(func() {
		httpCommands.stop()
		httpCommands.wait()
		httpCommands = prev
	})
	if err := runBinDetached(dir, "v6_sync.sh", "sync_macs"); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); {
		if _, err := os.Stat(filepath.Join(dir, "run", "ready")); err == nil {
			return dir
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("同步脚本未启动")
	return ""
}

func TestCommandDrain650Exit(t *testing.T) {
	dir := beginSync650(t, `cd "$HNC_DIR/run" || exit 2
trap 'echo done > released' EXIT
: > ready
while [ ! -f finish ]; do sleep 0.01; done`)
	httpCommands.stop()
	httpCommands.stop()
	if err := runBinDetached(dir, "v6_sync.sh", "sync_macs"); err == nil {
		t.Fatal("停止后仍接受同步任务")
	}
	if err := os.WriteFile(filepath.Join(dir, "run", "finish"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	httpCommands.wait()
	if got, err := os.ReadFile(filepath.Join(dir, "run", "released")); err != nil || string(got) != "done\n" {
		t.Fatalf("已入场的同步没有执行退出清理: %q %v", got, err)
	}
}

func TestCommandDrain650Bound(t *testing.T) {
	beginSync650(t, `: > "$HNC_DIR/run/ready"
exec sleep 9`)
	started := time.Now()
	httpCommands.stop()
	httpCommands.wait()
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("同步任务超出停服预算: %v", elapsed)
	}
}
