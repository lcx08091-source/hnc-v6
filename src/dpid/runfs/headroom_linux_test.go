//go:build linux || android

package runfs

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestTmpfsWriteReservesSpaceForControlFiles(t *testing.T) {
	const block = 4096
	const total = (32 << 20) / block
	const free = (5 << 20) / block
	if !hasHeadroom(total, free, 1<<20/block, block) {
		t.Fatal("write that leaves 4 MiB free was refused")
	}
	if hasHeadroom(total, free, 1<<20/block+1, block) {
		t.Fatal("write that would cross the tmpfs reserve was accepted")
	}
}

func TestTmpfsWritesShareReservationLock(t *testing.T) {
	dir, err := os.MkdirTemp("/dev/shm", "hnc-runfs-")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	run := filepath.Join(dir, "run")
	if err := os.Mkdir(run, 0700); err != nil {
		t.Fatal(err)
	}
	release, err := BeginWrite(filepath.Join(run, "snapshot.json"), 8192)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	lock, err := os.Open(filepath.Join(run, "runfs.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatalf("second writer could acquire lock: %v", err)
	}
	release()
	var fs syscall.Statfs_t
	if err := syscall.Statfs(run, &fs); err != nil {
		t.Fatal(err)
	}
	available := uint64(fs.Bavail) * uint64(fs.Bsize)
	if available >= uint64(^uint(0)>>1) {
		t.Skip("the filesystem exceeds the maximum write size on this platform")
	}
	if release, err := BeginWrite(filepath.Join(run, "snapshot.json"), int(available)+1); !errors.Is(err, syscall.ENOSPC) {
		if release != nil {
			release()
		}
		t.Fatalf("oversized reservation: %v", err)
	}
}
