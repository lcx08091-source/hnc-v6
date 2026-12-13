package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func isolatedWatchdogRuntime(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "run"), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel, stop, pause, root := watchdogCtx, cancelWatchdog, stopCh, pausePath, watchdogRuntimeDir
	watchdogCtx, cancelWatchdog = context.WithCancel(context.Background())
	stopCh = watchdogCtx.Done()
	pausePath = filepath.Join(dir, "data", "hnc.paused")
	watchdogRuntimeDir = dir
	t.Cleanup(func() {
		cancelWatchdog()
		watchdogCtx, cancelWatchdog, stopCh, pausePath, watchdogRuntimeDir = ctx, cancel, stop, pause, root
	})
	return dir
}

func TestRuntimeSwitchCancelsOldWatchdog(t *testing.T) {
	for _, marker := range []string{".hnc-sync-v1", ".rollback-runtime"} {
		t.Run(marker, func(t *testing.T) {
			dir := isolatedWatchdogRuntime(t)
			if watchdogShouldStop() {
				t.Fatal("空闲时不应停机")
			}
			pending := filepath.Join(dir, marker)
			if err := os.Mkdir(pending, 0700); err != nil {
				t.Fatal(err)
			}
			if !watchdogShouldStop() || !errors.Is(watchdogCtx.Err(), context.Canceled) {
				t.Fatal("切换期旧看门狗仍可继续守护")
			}
			if err := os.Remove(pending); err != nil {
				t.Fatal(err)
			}
			if !watchdogShouldStop() {
				t.Fatal("旧看门狗跨代复用")
			}
			if got := runAction("full_init"); !errors.Is(got.err, context.Canceled) {
				t.Fatalf("不能执行新一代脚本：%v", got.err)
			}
			if err := withRuntimeLaunchGuard(func() error { t.Fatal("不应拉起进程"); return nil }); !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		})
	}
}

func TestRuntimeLaunchChecksExclusiveLockAndReleases(t *testing.T) {
	dir := isolatedWatchdogRuntime(t)
	lock := filepath.Join(dir, "run", ".rollback-guard")
	f, err := os.Create(lock + ".fd")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	exclusive := func() error { return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) }
	unlock := func() {
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_UN); err != nil {
			t.Fatal(err)
		}
	}
	if err = exclusive(); err != nil {
		t.Fatal(err)
	}
	denied := func() error { t.Fatal("锁忙时执行了启动动作"); return nil }
	if err = withRuntimeLaunchGuard(denied); !errors.Is(err, errRuntimeSwitchBusy) {
		t.Fatal(err)
	}
	if got := spawnDaemon(filepath.Join(dir, "never-run"), nil, filepath.Join(dir, "out"), filepath.Join(dir, "pid")); !errors.Is(got, errRuntimeSwitchBusy) {
		t.Fatalf("真实启动入口绕过升级锁：%v", got)
	}
	unlock()
	want := errors.New("fixture start failure")
	if err = withRuntimeLaunchGuard(func() error {
		if busy := exclusive(); !errors.Is(busy, syscall.EWOULDBLOCK) {
			t.Fatalf("启动中没持有共享锁：%v", busy)
		}
		return want
	}); !errors.Is(err, want) {
		t.Fatal(err)
	}
	if err = exclusive(); err != nil {
		t.Fatal("错误路径未释放共享锁", err)
	}
	unlock()
	if err = os.Remove(lock + ".fd"); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(lock, 0700); err != nil {
		t.Fatal(err)
	}
	if err = withRuntimeLaunchGuard(denied); !errors.Is(err, errRuntimeSwitchBusy) {
		t.Fatal(err)
	}
	if err = os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	started := false
	if err = withRuntimeLaunchGuard(func() error {
		if err := os.Mkdir(lock, 0700); !os.IsExist(err) {
			t.Fatalf("无 flock 的脚本仍能在 exec 窗口启动切换：%v", err)
		}
		started = true
		return nil
	}); err != nil || !started {
		t.Fatal("锁已释放却无法恢复", err)
	}
	if _, err = os.Lstat(lock); !os.IsNotExist(err) {
		t.Fatalf("遗留旧系统目录锁：%v", err)
	}
	if err = withRuntimeLaunchGuard(func() error {
		if err := os.Rename(lock, lock+".previous"); err != nil {
			return err
		}
		return os.Mkdir(lock, 0700)
	}); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(lock); err != nil {
		t.Fatalf("不应回收另一代同名目录锁：%v", err)
	}
	if err = os.Symlink(filepath.Join(dir, "unknown"), lock+".fd"); err != nil {
		t.Fatal(err)
	}
	if err = withRuntimeLaunchGuard(denied); err == nil {
		t.Fatal("不可跟随升级锁链接")
	}
}
