package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func lockShortWait(t *testing.T) {
	t.Helper()
	old := rulesCrossLockTimeout
	rulesCrossLockTimeout = 100 * time.Millisecond
	t.Cleanup(func() { rulesCrossLockTimeout = old })
}

func TestRulesLockPreservesLiveOwnerRegardlessOfWallClock(t *testing.T) {
	lockShortWait(t)
	dir := t.TempDir()
	ld := filepath.Join(dir, "run", "json.lock")
	pid := strconv.Itoa(os.Getpid())
	writeFileT(t, filepath.Join(ld, "pid"), pid)
	writeFileT(t, filepath.Join(ld, "ts"), "1")
	release, err := acquireCrossProcJSONLock(dir)
	if release != nil {
		release()
	}
	if !errors.Is(err, errRulesLockTimeout) {
		t.Fatalf("错误拆掉活锁: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(ld, "pid")); err != nil || string(got) != pid {
		t.Fatalf("锁持有人变化 %q %v", got, err)
	}
}

func TestRulesLockReclaimsAbandonedDirectories(t *testing.T) {
	lockShortWait(t)
	for _, which := range []string{"missing_pid", "empty", "malformed", "stale_guard", "dead"} {
		t.Run(which, func(t *testing.T) {
			dir := t.TempDir()
			ld := filepath.Join(dir, "run", "json.lock")
			if err := os.MkdirAll(ld, 0700); err != nil {
				t.Fatal(err)
			}
			switch which {
			case "empty":
				writeFileT(t, filepath.Join(ld, "pid"), "")
			case "malformed":
				writeFileT(t, filepath.Join(ld, "pid"), "invalid")
			case "stale_guard", "dead":
				writeFileT(t, filepath.Join(ld, "pid"), "99999999")
			}
			old := time.Now().Add(-time.Minute)
			if which == "stale_guard" {
				if err := os.Mkdir(ld+".reclaim", 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Chtimes(ld+".reclaim", old, old); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Chtimes(ld, old, old); err != nil {
				t.Fatal(err)
			}
			release, err := acquireCrossProcJSONLock(dir)
			if err != nil {
				t.Fatalf("遗弃锁无法恢复 %v", err)
			}
			release()
			for _, name := range []string{ld, ld + ".reclaim"} {
				if _, err := os.Stat(name); !os.IsNotExist(err) {
					t.Fatalf("残留锁 %s %v", name, err)
				}
			}
		})
	}
}

func TestRulesLockReleaseCannotRemoveReplacement(t *testing.T) {
	lockShortWait(t)
	for _, pid := range []string{"", strconv.Itoa(os.Getpid()), "99999999"} {
		t.Run("owner="+pid, func(t *testing.T) {
			dir := t.TempDir()
			ld := filepath.Join(dir, "run", "json.lock")
			release, err := acquireCrossProcJSONLock(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			if err := os.Rename(ld, ld+".old"); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(ld, 0700); err != nil {
				t.Fatal(err)
			}
			if pid != "" {
				writeFileT(t, filepath.Join(ld, "pid"), pid)
			}
			release()
			if _, err := os.Stat(ld); err != nil {
				t.Fatalf("释放旧锁影响新锁 %v", err)
			}
		})
	}
}

func TestRulesLockRefusesLinksAndForeignContents(t *testing.T) {
	lockShortWait(t)
	for _, name := range []string{".json_fd", "json.lock", "unexpected_file"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			run := filepath.Join(dir, "run")
			if err := os.MkdirAll(run, 0700); err != nil {
				t.Fatal(err)
			}
			guard := filepath.Join(dir, "guard")
			entry := filepath.Join(run, name)
			switch name {
			case ".json_fd":
				writeFileT(t, guard, "keep")
				if err := os.Symlink(guard, entry); err != nil {
					t.Fatal(err)
				}
			case "json.lock":
				writeFileT(t, filepath.Join(guard, "pid"), "99999999")
				if err := os.Symlink(guard, entry); err != nil {
					t.Fatal(err)
				}
			default:
				entry = filepath.Join(run, "json.lock", "foreign")
				writeFileT(t, entry, "keep")
				writeFileT(t, filepath.Join(run, "json.lock", "pid"), "99999999")
			}
			release, err := acquireCrossProcJSONLock(dir)
			if release != nil {
				release()
			}
			if err == nil {
				t.Fatal("遇到非预期文件或链接时不应继续写配置")
			}
			if _, err := os.Lstat(entry); err != nil {
				t.Fatal("误删无关文件", err)
			}
		})
	}
}

// 使用仓库实际的 sh 写命令与 Go 锁，所有读写都指向 t.TempDir，不接触网络或真机。
func TestRulesLockCooperatesWithShell(t *testing.T) {
	lockShortWait(t)
	dir := t.TempDir()
	tool, err := filepath.Abs("../../bin/hnc_json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(tool); err != nil {
		t.Skip("source tree shell command unavailable")
	}
	path := filepath.Join(dir, "data", "rules.json")
	writeFileT(t, path, policyBackupRules(`"limit_enabled":true,"down_mbps":2,"up_mbps":0,"limit_target_up_mbps":1`))
	release, err := acquireCrossProcJSONLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", tool, "set-device", path, tMAC, "alias", "test", "str")
	cmd.Env = append(os.Environ(), "HNC="+dir, "HNC_TEST_MODE=1", "HNC_SKIP_PATH_HARDENING=1")
	done := make(chan error, 1)
	go func() { done <- cmd.Run() }()
	select {
	case err := <-done:
		t.Fatalf("shell 进入 Go 持有的临界区 %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(raw), "test") {
		t.Fatalf("shell 写入失败 %q %v", raw, err)
	}
	got, _, ok := readPolicyRules(dir)
	if !ok || got[tMAC].TargetUpKbit != 1000 {
		t.Fatalf("无关字段更新覆盖限速意图 %+v", got)
	}
}
