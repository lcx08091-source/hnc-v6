//go:build linux || android

// Package runfs 保护运行目录的 tmpfs 余量。
package runfs

import (
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
)

const tmpfsMagic = 0x01021994

var rejected atomic.Uint64

// BeginWrite 在同一个 tmpfs 上串行执行大文件的容量检查与写入。
// 调用方写完临时文件后释放锁。小型 PID、心跳与标记文件可使用预留空间。
func BeginWrite(path string, size int) (func(), error) {
	noop := func() {}
	if size <= 4096 {
		return noop, nil
	}
	root := filepath.Dir(path)
	for filepath.Base(root) != "run" {
		parent := filepath.Dir(root)
		if parent == root {
			return noop, nil
		}
		root = parent
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs(root, &fs); err != nil || fs.Type != tmpfsMagic {
		return noop, nil
	}
	lock, err := os.OpenFile(filepath.Join(root, "runfs.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		_ = lock.Close()
		return nil, err
	}
	release := func() { _ = lock.Close() }
	if err := syscall.Statfs(root, &fs); err != nil {
		release()
		return nil, err
	}
	blockSize := uint64(fs.Bsize)
	want := (uint64(size) + blockSize - 1) / blockSize
	if (fs.Files != 0 && fs.Ffree <= 8) || !hasHeadroom(uint64(fs.Blocks), uint64(fs.Bavail), want, blockSize) {
		release()
		rejected.Add(1)
		return nil, fmt.Errorf("runtime tmpfs reserve: need %d bytes with %d bytes free: %w", size, uint64(fs.Bavail)*blockSize, syscall.ENOSPC)
	}
	return release, nil
}

func hasHeadroom(total, free, want, blockSize uint64) bool {
	reserve := min(total/8, (6<<20)/blockSize)
	return free >= reserve && want <= free-reserve
}

func Rejected() uint64 { return rejected.Load() }
