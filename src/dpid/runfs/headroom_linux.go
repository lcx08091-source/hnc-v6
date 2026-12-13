//go:build linux || android

// Package runfs 保护运行目录的 tmpfs 余量。
package runfs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"
)

const tmpfsMagic = 0x01021994

var rejected atomic.Uint64

const maxReservationWait = 250 * time.Millisecond

// 只等待锁，不启动可能在超时之后取得并遗留锁的 goroutine。
func lockReservation(root string) (*os.File, error) {
	st, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, errors.New("unsafe tmpfs reservation directory")
	}
	path := filepath.Join(root, "runfs.lock")
	lock, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	held := false
	defer func() {
		if !held {
			_ = lock.Close()
		}
	}()
	st, err = lock.Stat()
	if err != nil {
		return nil, err
	}
	if !ValidRegular(st) {
		return nil, errors.New("unsafe tmpfs reservation lock")
	}
	deadline := time.Now().Add(maxReservationWait)
	for {
		err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			return nil, err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			rejected.Add(1)
			return nil, fmt.Errorf("runtime tmpfs reservation timeout: %w", syscall.EWOULDBLOCK)
		}
		time.Sleep(min(remaining, 10*time.Millisecond))
	}
	if !StillSource(path, st) {
		return nil, errors.New("tmpfs reservation lock changed")
	}
	held = true
	return lock, nil
}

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
	lock, err := lockReservation(root)
	if err != nil {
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
