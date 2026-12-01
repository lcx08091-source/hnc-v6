//go:build linux || android

// Package runfs protects the runtime tmpfs against large state writes.
package runfs

import (
	"fmt"
	"path/filepath"
	"sync/atomic"
	"syscall"
)

const tmpfsMagic = 0x01021994

var rejected atomic.Uint64

// CheckWrite accounts for the entire temporary file during atomic replacement.
// Small state writes can still use the reserve for locks, heartbeats and IPC.
func CheckWrite(path string, size int) error {
	if size <= 4096 {
		return nil
	}
	dir := filepath.Dir(path)
	found := false
	for parent := dir; parent != "." && parent != filepath.Dir(parent); parent = filepath.Dir(parent) {
		if filepath.Base(parent) == "run" {
			found = true
			break
		}
	}
	if !found {
		return nil
	}

	var fs syscall.Statfs_t
	if err := syscall.Statfs(dir, &fs); err != nil || fs.Type != tmpfsMagic || fs.Bsize <= 0 {
		return nil
	}
	blockSize := uint64(fs.Bsize)
	want := (uint64(size) + blockSize - 1) / blockSize
	if fs.Files != 0 && fs.Ffree <= 8 || !hasHeadroom(uint64(fs.Blocks), uint64(fs.Bavail), want, blockSize) {
		rejected.Add(1)
		return fmt.Errorf("runtime tmpfs reserve: need %d bytes with %d bytes free: %w", size, uint64(fs.Bavail)*blockSize, syscall.ENOSPC)
	}
	return nil
}

func hasHeadroom(total, free, want, blockSize uint64) bool {
	reserve := min(total/8, (6<<20)/blockSize)
	return free >= reserve && want <= free-reserve
}

func Rejected() uint64 { return rejected.Load() }
