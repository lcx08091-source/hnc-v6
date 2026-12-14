package main

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 与 ./bin/v6_sync.sh 共用目录锁。原生单次恢复有可能超过 60 秒，
// 存活的 PID 不能仅凭时间回收。目录代次和 pid 内容都相同才允许释放。
func sameV6LockDir(root *os.Root, path string) bool {
	got, err := root.Stat(".")
	if err != nil {
		return false
	}
	current, err := os.Lstat(path)
	return err == nil && current.IsDir() && os.SameFile(current, got)
}

func reclaimV6SyncLock(path string) bool {
	return reclaimDPLock(path, "pid")
}

func acquireV6SyncLock(hncDir string) (func(), error) {
	hncDir = strings.TrimSpace(hncDir)
	if hncDir == "" {
		return func() {}, nil
	}
	runDir := filepath.Join(hncDir, "run")
	if err := os.MkdirAll(runDir, 0755); err != nil {
		return nil, err
	}
	path := filepath.Join(runDir, "v6_sync.lock")
	self := strconv.Itoa(os.Getpid())
	for round := 0; round < dpTCLockMaxRounds; round++ {
		if err := os.Mkdir(path, 0700); err != nil {
			if !errors.Is(err, os.ErrExist) {
				return nil, err
			}
			if !reclaimV6SyncLock(path) {
				time.Sleep(dpLockPollInterval)
			}
			continue
		}
		lock, err := pinDPLock(path)
		if err != nil {
			return nil, err
		}
		ticket, err := lock.publish("pid", self+"\n")
		if err != nil {
			lock.Close()
			return nil, err
		}
		return sync.OnceFunc(func() {
			defer lock.Close()
			lock.releaseRecord("pid", ticket)
		}), nil
	}
	return nil, errors.New("v6_sync.lock busy timeout")
}
