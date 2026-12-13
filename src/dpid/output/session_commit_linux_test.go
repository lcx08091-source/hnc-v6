package output

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// 等到发布者已在等待 tmpfs 预留锁后才换入外部文件。仅在私有子目录读写。
func TestSessionPublishAfterReservation620(t *testing.T) {
	var fs syscall.Statfs_t
	if syscall.Statfs("/dev/shm", &fs) != nil || fs.Type != 0x01021994 || uint64(fs.Bavail)*uint64(fs.Bsize) < 8<<20 {
		t.Skip("需要可用的私有 tmpfs")
	}
	root, err := os.MkdirTemp("/dev/shm", "hnc-ready-")
	if err != nil {
		t.Skipf("tmpfs 不可写 %v", err)
	}
	defer os.RemoveAll(root)
	run := filepath.Join(root, "run")
	if err := os.Mkdir(run, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(run, "dpi_ipname.json")
	var receipt sessionSnapshot
	if err := receipt.publish(path, []byte("old"), true); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(run, "runfs.lock")
	f, err := os.Create(lock)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	next := path + ".next"
	if err := os.WriteFile(next, []byte("foreign"), 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- receipt.publish(path, bytes.Repeat([]byte{'x'}, 5000), true) }()
	deadline := time.Now().Add(time.Second)
	waiting := false
	for !waiting && time.Now().Before(deadline) {
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			<-done
			t.Skipf("无法确认临时锁状态 %v", err)
		}
		count := 0
		for _, e := range entries {
			if target, _ := os.Readlink(filepath.Join("/proc/self/fd", e.Name())); target == lock {
				count++
			}
		}
		if count == 2 {
			waiting = true
			break
		}
		time.Sleep(time.Millisecond)
	}
	if !waiting {
		t.Fatalf("没有等到发布者 %v", <-done)
	}
	err = os.Rename(next, path)
	unlock := syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	writeErr := <-done
	if err != nil || unlock != nil {
		t.Fatal(err, unlock)
	}
	if writeErr == nil || errors.Is(writeErr, syscall.EWOULDBLOCK) {
		t.Errorf("未在提交前拒绝替换 %v", writeErr)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "foreign" {
		t.Errorf("误覆盖外部文件 len=%d err=%v", len(got), err)
	}
}
