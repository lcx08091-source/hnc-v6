package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestV6SyncLiveOwnerAndReplacement(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, "run", "v6_sync.lock")
	owner := filepath.Join(lock, "pid")
	if err := os.MkdirAll(lock, 0700); err != nil {
		t.Fatal(err)
	}
	pid := fmt.Sprintf("%d\n", os.Getpid())
	if err := os.WriteFile(owner, []byte(pid), 0600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(lock, old, old); err != nil {
		t.Fatal(err)
	}
	if reclaimV6SyncLock(lock) {
		t.Fatal("活跃锁被超时回收")
	}
	if b, err := os.ReadFile(owner); err != nil || string(b) != pid {
		t.Fatalf("原持有者被覆盖: %q %v", b, err)
	}
	if err := os.Remove(owner); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	unlock, err := acquireV6SyncLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(lock, lock+".previous"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(lock, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(owner, []byte(pid), 0600); err != nil {
		t.Fatal(err)
	}
	unlock()
	unlock()
	if _, err := os.Stat(owner); err != nil {
		t.Fatalf("原持有者释放时删除了同 PID 的新目录: %v", err)
	}
}

func TestV6SyncDoNotReleaseMissingOwner(t *testing.T) {
	dir := t.TempDir()
	unlock, err := acquireV6SyncLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(dir, "run", "v6_sync.lock")
	if err := os.Remove(filepath.Join(lock, "pid")); err != nil {
		t.Fatal(err)
	}
	unlock()
	if _, err := os.Stat(lock); err != nil {
		t.Fatalf("缺少 PID 时误删未确认目录: %v", err)
	}
}

func TestV6SyncSnapshotGenerationAndWriteErrors(t *testing.T) {
	dir := t.TempDir()
	mac := "aa:bb:cc:00:00:05"
	if err := writeNativeV6SyncSnapshot(dir, "wlan2", mac, 5, true, []string{"2408:1::5", "2408:0001::5"}, 1000, 3, 9); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "run", "v6", mac)
	expected := "#hnc_v6 iface=wlan2 mark=5 ing=1 ifindex=3 ifbindex=9\n2408:1::5 1000\n"
	if b, err := os.ReadFile(path); err != nil || string(b) != expected {
		t.Fatalf("unexpected snapshot %q (%v)", b, err)
	}
	for _, bad := range []string{"2408:1::5\n1", "not-an-address", "192.0.2.1", "::", "fe80::10"} {
		if err := writeNativeV6SyncSnapshot(dir, "wlan2", mac, 5, false, []string{bad}, 1010); err == nil {
			t.Errorf("accepted address %q", bad)
		}
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != expected {
		t.Fatalf("invalid update changed snapshot %q (%v)", b, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := writeNativeV6SyncSnapshot(dir, "wlan2", mac, 5, false, []string{"2408:1::5"}, 1010); err == nil {
		t.Fatal("replacing an existing directory must fail")
	}
}

func TestV6SyncLockContention(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "run", "v6_sync.lock")
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "pid"), []byte("99999999\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var active atomic.Int32
	const n = 12
	done := make(chan error, n)
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		go func() {
			<-start
			release, err := acquireV6SyncLock(dir)
			if err != nil {
				done <- err
				return
			}
			if active.Add(1) != 1 {
				err = fmt.Errorf("multiple active writers")
			}
			time.Sleep(time.Millisecond)
			active.Add(-1)
			release()
			done <- err
		}()
	}
	close(start)
	for i := 0; i < n; i++ {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	if dirs, err := os.ReadDir(filepath.Dir(path)); err != nil || len(dirs) != 0 {
		t.Errorf("残留锁: %v %v", dirs, err)
	}
}
